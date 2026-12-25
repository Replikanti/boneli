//! The format's and the verdict's edge cases (#13, ADR-058).

use boneli_app::{
    CaseOutcome, CatalogueImage, ExitStatus, ImageOrigin, Limits, PodLimits, Refusals,
    RelativePath, ReplicaConfig, ReplicaError, TestCase,
};

use crate::config::{
    Arch, Config, GITHUB_DOMAINS, LoadPolicy, MAX_BASELINE_FILES, MAX_BASELINE_FILES_BYTES,
    MAX_CONTAINERS, MAX_EGRESS, MAX_EXCLUDED_FILES, MAX_LIVE_COPIES, load,
};
use crate::junit::write_vitest_shape;
use crate::template::Placeholder;
use crate::verdict::{SuiteOutput, baseline, single, single_test};

const NODE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// A configuration that passes every rule: two containers, a database
/// service, data, one suite. The last key of the file is the last suite's
/// `environment`, so every proper prefix lacks a required key.
pub(crate) const VALID: &str = r#"format = 1
name = "fixture"

[repository]
url = "https://example.com/acme/app"
commit = "0123456789abcdef0123456789abcdef01234567"

[[container]]
name = "app"
image = "library/node"
digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

[[container]]
name = "db"
image = "library/postgres"
digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

[limits.prepare]
memory_bytes = 10737418240
processes = 1024
cpu_millis = 4000
workspace_bytes = 4294967296
workspace_inodes = 600000
tmp_bytes = 2147483648
shm_bytes = 67108864

[limits.run]
memory_bytes = 8589934592
processes = 1024
cpu_millis = 4000
workspace_bytes = 1073741824
workspace_inodes = 100000
tmp_bytes = 1073741824
shm_bytes = 67108864

[[service]]
name = "postgres"
container = "db"
start = ["/bin/sh", "-c", "initdb -D /tmp/pg && exec postgres -D /tmp/pg -k /tmp"]
health = ["/usr/bin/pg_isready", "-h", "127.0.0.1"]
health_ms = 60000

[prepare]
egress = ["registry.npmjs.org:443"]
egress_port = 3128

[[prepare.step]]
container = "app"
run = ["/usr/local/bin/npm", "ci", "--ignore-scripts"]
wall_ms = 1800000
output_bytes = 16777216
environment = { HOME = "/tmp/home" }

[prepare.seal]
paths = []
discover = "node_modules"

[[setup.step]]
container = "app"
run = ["/bin/cp", ".env.example", ".env"]
wall_ms = 60000
output_bytes = 65536
environment = {}

[data]
container = "db"
environment = { PGUSER = "postgres" }
maintenance_database = "postgres"
seed_database = "app_seed"
url = "postgresql://postgres@127.0.0.1:5432/{database}"
max_live_copies = 4

[[data.step]]
container = "app"
run = ["/workspace/node_modules/.bin/migrate", "up"]
wall_ms = 600000
output_bytes = 8388608
environment = { DATABASE_URL = "{seed_url}" }

[tests]
junit = "/tmp/junit.xml"
report_bytes = 33554432
failure_exit = 1
runner_paths = ["vitest.config.ts"]

[[tests.suite]]
name = "unit"
suffixes = [".test.ts", ".test.tsx"]
baseline = ["/workspace/node_modules/.bin/vitest", "run", "--reporter=junit", "--outputFile.junit={junit}"]
single = ["/workspace/node_modules/.bin/vitest", "run", "{test_file}", "-t", "{test_name_pattern}", "--reporter=junit", "--outputFile.junit={junit}"]
exclude_arm64 = ["--exclude", "src/flaky.test.ts"]
excluded_files_arm64 = ["src/flaky.test.ts"]
wall_ms = 2400000
output_bytes = 8388608
min_passed = 100
environment = { TZ = "UTC", DATABASE_URL = "{database_url}" }"#;

/// [`VALID`]'s exclusion: its arguments on arm64 and the file they keep
/// out (#17, ADR-065 D7).
const EXCLUSION: &str = "exclude_arm64 = [\"--exclude\", \"src/flaky.test.ts\"]\nexcluded_files_arm64 = [\"src/flaky.test.ts\"]\n";

/// A suite inserted before the last one.
const TIMEZONE_SUITE: &str = r#"[[tests.suite]]
name = "timezone"
suffixes = [".timezone.test.ts"]
baseline = ["/workspace/node_modules/.bin/vitest", "run", "--reporter=junit", "--outputFile.junit={junit}"]
single = ["/workspace/node_modules/.bin/vitest", "run", "{test_file}", "-t", "{test_name_pattern}", "--reporter=junit", "--outputFile.junit={junit}"]
wall_ms = 600000
output_bytes = 8388608
min_passed = 2
environment = { TZ = "America/Los_Angeles" }

"#;

fn operator(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn load_str(text: &str) -> Result<Config, ReplicaError> {
    load(&operator(text), &LoadPolicy::default())
}

/// `text` with `from` replaced once; `from` must be there.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "the fixture has no {from:?}");
    text.replacen(from, to, 1)
}

fn valid_with(from: &str, to: &str) -> String {
    edit(VALID, from, to)
}

#[track_caller]
fn refused_at(text: &str, at: &str) -> String {
    match load_str(text) {
        Err(ReplicaError::Config { detail }) => {
            assert!(
                detail.starts_with(at),
                "expected a refusal at {at:?}, got {detail:?}"
            );
            detail
        }
        other => panic!("expected Config at {at:?}, got {other:?}"),
    }
}

/// [`VALID`]'s service commands, which an agent's configuration does not
/// have (ADR-097, D4).
const VALID_COMMANDS: &str = "start = [\"/bin/sh\", \"-c\", \"initdb -D /tmp/pg && exec postgres -D /tmp/pg -k /tmp\"]\n\
health = [\"/usr/bin/pg_isready\", \"-h\", \"127.0.0.1\"]\n";

/// The declared server that replaces them (ADR-097, D1).
const VALID_DECLARED: &str =
    "postgresql = { bin = \"/usr/lib/postgresql/17/bin\", max_wal_size = \"128MB\" }\n";

/// `text` with [`VALID`]'s service declared.
fn declared(text: &str) -> String {
    edit(text, VALID_COMMANDS, VALID_DECLARED)
}

/// [`VALID`] without its `exclude_arm64` line and with its server
/// declared: an agent's configuration declares no exclusion (ADR-072,
/// D2) and starts no service of its own (ADR-097, D4).
pub(crate) fn agent_valid() -> String {
    declared(&valid_with(EXCLUSION, ""))
}

fn agent(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Agent,
    }
}

fn catalogue(image: &str, digest: &str) -> CatalogueImage {
    CatalogueImage {
        image: String::from(image),
        digest: String::from(digest),
    }
}

/// [`VALID`]'s two images.
fn valid_images() -> Vec<CatalogueImage> {
    vec![
        catalogue("library/node", NODE),
        catalogue("library/postgres", &format!("sha256:{}", "2".repeat(64))),
    ]
}

/// [`VALID`]'s largest pod limits: its `[limits.prepare]`, which is at
/// or above `[limits.run]` in every field.
fn valid_max_pod() -> PodLimits {
    PodLimits {
        memory_bytes: 10_737_418_240,
        processes: 1024,
        cpu_millis: 4000,
        workspace_bytes: 4_294_967_296,
        workspace_inodes: 600_000,
        tmp_bytes: 2_147_483_648,
        shm_bytes: 67_108_864,
    }
}

/// [`VALID`]'s longest command (the suite's 2,400,000 ms) and largest
/// bound (`report_bytes`, 32 MiB).
pub(crate) fn valid_max_command() -> Limits {
    Limits {
        wall_ms: 2_400_000,
        output_bytes: 33_554_432,
    }
}

/// A policy at [`VALID`]'s own values, so [`agent_valid`] loads as an
/// agent's at every maximum.
pub(crate) fn valid_policy() -> LoadPolicy {
    LoadPolicy::new(
        &["registry.npmjs.org:443"],
        &valid_images(),
        valid_max_pod(),
        valid_max_command(),
    )
    .expect("a valid policy")
}

/// `text` as an agent's under `policy` is `Config` at `at`.
#[track_caller]
fn agent_refused_at(text: &str, policy: &LoadPolicy, at: &str) -> String {
    match load(&agent(text), policy) {
        Err(ReplicaError::Config { detail }) => {
            assert!(
                detail.starts_with(at),
                "expected a refusal at {at:?}, got {detail:?}"
            );
            detail
        }
        other => panic!("expected Config at {at:?}, got {other:?}"),
    }
}

#[track_caller]
fn accepted(text: &str) -> Config {
    match load_str(text) {
        Ok(config) => config,
        Err(e) => panic!("expected the configuration to load, got {e:?}"),
    }
}

#[test]
fn valid_fixture_loads() {
    let c = accepted(VALID);
    assert_eq!(c.name, "fixture");
    assert_eq!(c.containers.len(), 2);
    assert_eq!(c.prepare.egress, ["registry.npmjs.org:443"]);
    assert_eq!(c.prepare.egress_port, 3128);
    assert_eq!(c.prepare.seal.discover.as_deref(), Some("node_modules"));
    assert_eq!(c.setup.len(), 1);
    assert_eq!(c.services[0].health_ms, 60_000);
    let data = c.data.expect("data");
    assert_eq!(data.max_live_copies, 4);
    assert_eq!(data.seed_database, "app_seed");
    assert_eq!(
        c.tests.suites[0].single.program,
        "/workspace/node_modules/.bin/vitest"
    );
    assert!(c.tests.suites[0].exclude[0].is_empty());
    assert_eq!(c.tests.suites[0].exclude[1].len(), 2);
    assert_eq!(c.tests.suites[0].min_passed, 100);
    assert_eq!(
        crate::egress(&operator(VALID), &LoadPolicy::default()),
        Ok(vec![String::from("registry.npmjs.org:443")])
    );
    assert_eq!(
        crate::check(&operator(VALID), &LoadPolicy::default()),
        Ok(())
    );
}

#[test]
fn empty_config_refused() {
    let detail = refused_at("", "format");
    assert!(detail.contains("missing"), "{detail}");
}

#[test]
fn config_prefixes_never_panic() {
    let bytes = VALID.as_bytes();
    assert!(load_str(VALID).is_ok());
    for end in 0..bytes.len() {
        let config = ReplicaConfig {
            bytes: bytes[..end].to_vec(),
            origin: ImageOrigin::Operator,
        };
        assert!(
            matches!(
                load(&config, &LoadPolicy::default()),
                Err(ReplicaError::Config { .. })
            ),
            "prefix of {end} bytes"
        );
    }
}

#[test]
fn unknown_format_version_refused() {
    refused_at(&valid_with("format = 1", "format = 2"), "format");
    refused_at(&valid_with("format = 1", "format = \"1\""), "format");
    refused_at(&valid_with("format = 1", "format = 0"), "format");
}

#[test]
fn unknown_key_refused() {
    refused_at(&format!("extra = 1\n{VALID}"), "extra: unknown key");
    refused_at(
        &valid_with("name = \"app\"\n", "name = \"app\"\ntag = \"22\"\n"),
        "container[0].tag: unknown key",
    );
    refused_at(
        &valid_with("health_ms = 60000", "health_ms = 60000\nretries = 3"),
        "service[0].retries: unknown key",
    );
    refused_at(
        &valid_with("wall_ms = 2400000", "wall_ms = 2400000\ntimeout = 1"),
        "tests.suite[0].timeout: unknown key",
    );
    refused_at(
        &valid_with("exclude_arm64 =", "exclude_x86_64 ="),
        "tests.suite[0].exclude_x86_64: unknown key",
    );
    // The total minimum and the quarantine of the first draft are gone:
    // a configuration that still has them is refused, not half read.
    refused_at(
        &valid_with("failure_exit = 1", "failure_exit = 1\nmin_passed = 100"),
        "tests.min_passed: unknown key",
    );
    refused_at(
        &valid_with(
            "failure_exit = 1",
            "failure_exit = 1\nquarantine = [{ file = \"src/a.test.ts\", name = \"a\", reason = \"r\" }]",
        ),
        "tests.quarantine: unknown key",
    );
    refused_at(
        &valid_with("[limits.run]", "[limits.agent]\n\n[limits.run]"),
        "limits.agent: unknown key",
    );
    refused_at(
        &valid_with(
            "discover = \"node_modules\"",
            "discover = \"node_modules\"\nexclude = []",
        ),
        "prepare.seal.exclude: unknown key",
    );
    refused_at(
        &valid_with(
            "[[setup.step]]",
            "[setup]\nparallel = true\n\n[[setup.step]]",
        ),
        "setup.parallel: unknown key",
    );
}

#[test]
fn missing_keys_refused() {
    refused_at(&valid_with("name = \"fixture\"\n", ""), "name: missing");
    refused_at(
        &valid_with("egress_port = 3128\n", ""),
        "prepare.egress_port: missing",
    );
    refused_at(
        &valid_with("health_ms = 60000\n", ""),
        "service[0].health_ms: missing",
    );
    refused_at(
        &valid_with("report_bytes = 33554432\n", ""),
        "tests.report_bytes: missing",
    );
    refused_at(
        &valid_with("min_passed = 100\n", ""),
        "tests.suite[0].min_passed: missing",
    );
    // Optional parts may be left out.
    let without_data = edit(
        &edit(
            VALID,
            &VALID[VALID.find("[data]").expect("data")..VALID.find("[tests]").expect("tests")],
            "",
        ),
        ", DATABASE_URL = \"{database_url}\"",
        "",
    );
    let c = accepted(&without_data);
    assert!(c.data.is_none());
    let bare = edit(
        &edit(
            &without_data,
            &without_data[without_data.find("[[service]]").expect("service")
                ..without_data.find("[prepare]").expect("prepare")],
            "",
        ),
        &without_data[without_data.find("[[setup.step]]").expect("setup")
            ..without_data.find("[tests]").expect("tests")],
        "",
    );
    let bare = edit(&bare, EXCLUSION, "");
    let bare = edit(
        &bare,
        "[repository]\nurl = \"https://example.com/acme/app\"\ncommit = \"0123456789abcdef0123456789abcdef01234567\"\n",
        "",
    );
    let c = accepted(&bare);
    assert!(c.services.is_empty() && c.setup.is_empty() && c.repository.is_none());
    assert!(c.tests.suites[0].exclude.iter().all(Vec::is_empty));
}

fn containers(n: usize) -> String {
    let mut text = String::new();
    let names = ["app", "db", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9"];
    for name in names.iter().take(n) {
        text.push_str(&format!(
            "[[container]]\nname = \"{name}\"\nimage = \"library/node\"\ndigest = \"{NODE}\"\n\n"
        ));
    }
    text
}

fn with_containers(n: usize) -> String {
    let start = VALID.find("[[container]]").expect("containers");
    let end = VALID.find("[limits.prepare]").expect("limits");
    // The run limits of the fixture hold 2 containers; 8 need smaller tmp.
    let text = edit(VALID, &VALID[start..end], &containers(n));
    edit(&text, "tmp_bytes = 1073741824", "tmp_bytes = 67108864")
}

#[test]
fn count_bounds() {
    // Containers: 1 and 8 accepted, 0 and 9 refused.
    let one = edit(
        &edit(
            &with_containers(1),
            &VALID[VALID.find("[[service]]").expect("s")..VALID.find("[prepare]").expect("p")],
            "",
        ),
        "container = \"db\"\nenvironment = { PGUSER",
        "container = \"app\"\nenvironment = { PGUSER",
    );
    assert_eq!(accepted(&one).containers.len(), 1);
    assert_eq!(
        accepted(&with_containers(MAX_CONTAINERS)).containers.len(),
        8
    );
    refused_at(&with_containers(MAX_CONTAINERS + 1), "container: 9 entries");
    let absent = edit(
        VALID,
        &VALID[VALID.find("[[container]]").expect("c")..VALID.find("[limits.prepare]").expect("l")],
        "",
    );
    refused_at(&absent, "container: missing");
    let none = edit(
        &absent,
        "name = \"fixture\"\n",
        "name = \"fixture\"\ncontainer = []\n",
    );
    refused_at(&none, "container: 0 entries");

    // Egress: 32 accepted, 33 refused.
    let hosts = |n: usize| {
        (0..n)
            .map(|k| format!("\"h{k}.example.org:443\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let egress = |n: usize| {
        valid_with(
            "egress = [\"registry.npmjs.org:443\"]",
            &format!("egress = [{}]", hosts(n)),
        )
    };
    assert_eq!(accepted(&egress(MAX_EGRESS)).prepare.egress.len(), 32);
    refused_at(&egress(MAX_EGRESS + 1), "prepare.egress: 33 entries");
    assert!(accepted(&egress(0)).prepare.egress.is_empty());

    // Live copies, with no excluded file: 3 and 8 accepted, 2 and 9
    // refused. The fix gate's last pod holds 3 (#17, ADR-065 D8).
    let copies = |n: u64| {
        edit(
            &agent_valid(),
            "max_live_copies = 4",
            &format!("max_live_copies = {n}"),
        )
    };
    for n in [3, MAX_LIVE_COPIES] {
        assert_eq!(accepted(&copies(n)).data.expect("data").max_live_copies, n);
    }
    for n in [0, 1, 2, MAX_LIVE_COPIES + 1] {
        refused_at(&copies(n), "data.max_live_copies");
    }
}

#[test]
fn duplicates_refused() {
    let twin = with_containers(2).replace("name = \"db\"\nimage", "name = \"app\"\nimage");
    refused_at(&twin, "container: two containers are named \"app\"");
    let service =
        &VALID[VALID.find("[[service]]").expect("s")..VALID.find("[prepare]").expect("p")];
    refused_at(
        &valid_with(service, &format!("{service}{service}")),
        "service: two services are named \"postgres\"",
    );
    let suite = &VALID[VALID.find("[[tests.suite]]").expect("suite")..];
    refused_at(
        &format!("{VALID}\n\n{suite}"),
        "tests.suite: two suites are named \"unit\"",
    );
    // Egress entries compare in canonical form.
    refused_at(
        &valid_with(
            "egress = [\"registry.npmjs.org:443\"]",
            "egress = [\"registry.npmjs.org:443\", \"Registry.NPMJS.org:443\"]",
        ),
        "prepare.egress[1]: registry.npmjs.org:443 is listed twice",
    );
    // TOML itself refuses a key twice in one table.
    let detail = refused_at(
        &valid_with("{ TZ = \"UTC\",", "{ TZ = \"UTC\", TZ = \"GMT\","),
        "format",
    );
    assert!(detail.contains("DuplicateKey"), "{detail}");
    refused_at(
        &valid_with(
            "suffixes = [\".test.ts\", ",
            "suffixes = [\".test.ts\", \".test.ts\", ",
        ),
        "tests.suite[0].suffixes[1]",
    );
}

#[test]
fn image_needs_a_digest() {
    let digest =
        "digest = \"sha256:1111111111111111111111111111111111111111111111111111111111111111\"";
    refused_at(
        &valid_with(&format!("{digest}\n"), ""),
        "container[0].digest: missing",
    );
    for bad in [
        "sha256:111111111111111111111111111111111111111111111111111111111111111",
        "sha256:11111111111111111111111111111111111111111111111111111111111111111",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha512:1111111111111111111111111111111111111111111111111111111111111111",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "sha256:111111111111111111111111111111111111111111111111111111111111111g",
        "22",
        "",
    ] {
        refused_at(
            &valid_with(digest, &format!("digest = \"{bad}\"")),
            "container[0].digest",
        );
    }
    for bad in [
        "library/node:22",
        "library/node@sha256:1111",
        "Library/node",
        "library//node",
        "/library/node",
        "",
        "library/node ",
    ] {
        refused_at(
            &valid_with("image = \"library/node\"", &format!("image = \"{bad}\"")),
            "container[0].image",
        );
    }
    // A registry port is not a tag.
    accepted(&valid_with(
        "image = \"library/node\"",
        "image = \"registry.example:5000/team/node\"",
    ));
}

fn egress_one(entry: &str) -> String {
    valid_with(
        "egress = [\"registry.npmjs.org:443\"]",
        &format!("egress = [\"{entry}\"]"),
    )
}

#[test]
fn egress_refuses_github_hosts() {
    for host in [
        "github.com:443",
        "api.github.com:443",
        "GitHub.com:443",
        "codeload.github.com:443",
        "raw.githubusercontent.com:443",
        "objects.githubusercontent.com:443",
        "x.github.io:443",
        "github.githubassets.com:443",
        "ghcr.io:443",
        "pkg-containers.ghcr.io:443",
    ] {
        let detail = refused_at(&egress_one(host), "prepare.egress[0]");
        assert!(detail.contains("GitHub"), "{host}: {detail}");
    }
    // `github.com.` has an empty last label, which the proxy's grammar
    // refuses before the list.
    refused_at(&egress_one("github.com.:443"), "prepare.egress[0]");
    assert_eq!(GITHUB_DOMAINS.len(), 5);
}

#[test]
fn egress_matches_on_label_boundary() {
    for host in [
        "notgithub.com:443",
        "github.com.example.org:443",
        "githubusercontent.com.example.org:443",
        "myghcr.io:443",
        "github.co:443",
    ] {
        let c = accepted(&egress_one(host));
        assert_eq!(c.prepare.egress, [host], "{host}");
    }
}

#[test]
fn egress_refuses_non_ascii_and_blanks() {
    for entry in [
        "g\u{456}thub.com:443",
        "git\u{200b}hub.com:443",
        " registry.npmjs.org:443",
        "registry.npmjs.org:443 ",
        "registry.npmjs.org\t:443",
        "registry.npmjs.org: 443",
        "",
        "registry.npmjs.org",
        "*.npmjs.org:443",
        "https://registry.npmjs.org:443",
        "registry.npmjs.org:443/",
        "user@registry.npmjs.org:443",
    ] {
        let detail = refused_at(&egress_one(entry), "prepare.egress[0]");
        assert!(detail.contains("grammar"), "{entry:?}: {detail}");
    }
}

#[test]
fn egress_refuses_ip_literals() {
    for entry in [
        "140.82.112.3:443",
        "[::1]:443",
        "127.0.0.1:443",
        "[2001:db8::1]:443",
    ] {
        let detail = refused_at(&egress_one(entry), "prepare.egress[0]");
        assert!(detail.contains("IP address"), "{entry}: {detail}");
    }
    // Numeric forms only `inet_aton` reads are refused by the grammar.
    for entry in ["127.1:443", "2130706433:443", "0x7f.1:443"] {
        refused_at(&egress_one(entry), "prepare.egress[0]");
    }
}

#[test]
fn egress_requires_port_443() {
    for entry in [
        "registry.npmjs.org:80",
        "registry.npmjs.org:8443",
        "registry.npmjs.org:0",
    ] {
        refused_at(&egress_one(entry), "prepare.egress[0]");
    }
    // The canonical port form is what the proxy would see.
    assert_eq!(
        accepted(&egress_one("Registry.NPMjs.org:0443"))
            .prepare
            .egress,
        ["registry.npmjs.org:443"]
    );
}

#[test]
fn agent_egress_needs_the_operator_list() {
    let agent = |text: &str, policy: &LoadPolicy| {
        load(
            &ReplicaConfig {
                bytes: text.as_bytes().to_vec(),
                origin: ImageOrigin::Agent,
            },
            policy,
        )
    };
    let none = agent(&agent_valid(), &LoadPolicy::default());
    assert!(
        matches!(&none, Err(ReplicaError::Config { detail }) if detail.contains("operator's list")),
        "{none:?}"
    );
    let with_hosts = |hosts: &[&str]| {
        LoadPolicy::new(hosts, &valid_images(), valid_max_pod(), valid_max_command())
    };
    let policy = with_hosts(&["REGISTRY.npmjs.org:443"]).expect("a valid policy");
    assert_eq!(policy.agent_egress(), ["registry.npmjs.org:443"]);
    let loaded = agent(&agent_valid(), &policy).expect("on the list");
    assert_eq!(loaded.origin, ImageOrigin::Agent);
    // The operator's own configuration needs no list.
    assert_eq!(accepted(VALID).origin, ImageOrigin::Operator);
    // The policy itself follows the same rules.
    for bad in ["github.com:443", "1.2.3.4:443", "registry.npmjs.org:80"] {
        assert!(with_hosts(&[bad]).is_err(), "{bad}");
    }
}

#[test]
fn placeholder_not_in_program() {
    for program in ["{junit}", "{test_file}", "/bin/{junit}", "{{x}}"] {
        let text = valid_with(
            "single = [\"/workspace/node_modules/.bin/vitest\"",
            &format!("single = [\"{program}\""),
        );
        refused_at(&text, "tests.suite[0].single[0]");
    }
}

#[test]
fn program_must_be_absolute() {
    for program in [
        "vitest",
        "./vitest",
        "node_modules/.bin/vitest",
        "/",
        "//bin/sh",
        "/bin/../sh",
        "/bin/",
        "",
    ] {
        let text = valid_with(
            "run = [\"/usr/local/bin/npm\"",
            &format!("run = [\"{program}\""),
        );
        refused_at(&text, "prepare.step[0].run[0]");
    }
    refused_at(
        &valid_with(
            "run = [\"/usr/local/bin/npm\", \"ci\", \"--ignore-scripts\"]",
            "run = []",
        ),
        "prepare.step[0].run: 0 entries",
    );
}

#[test]
fn agent_placeholders_only_whole_arguments() {
    let single = "\"{test_file}\", \"-t\", \"{test_name_pattern}\"";
    for (to, why) in [
        (
            "\"--x={test_file}\", \"-t\", \"{test_name_pattern}\"",
            "whole argument",
        ),
        (
            "\"{test_file}\", \"-t={test_name_pattern}\"",
            "whole argument",
        ),
        ("\"-t\", \"{test_name_pattern}\"", "exactly once"),
        ("\"{test_file}\"", "exactly once"),
        (
            "\"{test_file}\", \"{test_file}\", \"-t\", \"{test_name_pattern}\"",
            "exactly once",
        ),
    ] {
        let detail = refused_at(&valid_with(single, to), "tests.suite[0].single");
        assert!(detail.contains(why), "{to}: {detail}");
    }
    // Test placeholders belong to the single command only.
    refused_at(
        &valid_with("\"run\", \"--reporter=junit\"", "\"run\", \"{test_file}\""),
        "tests.suite[0].baseline[2]",
    );
}

#[test]
fn unknown_placeholder_refused() {
    refused_at(
        &valid_with("\"ci\", \"--ignore-scripts\"", "\"ci\", \"{foo}\""),
        "prepare.step[0].run[2]",
    );
    refused_at(
        &valid_with("TZ = \"UTC\"", "TZ = \"{tz}\""),
        "tests.suite[0].environment.TZ",
    );
    // A placeholder outside its places.
    for (from, to, at) in [
        (
            "\"ci\", \"--ignore-scripts\"",
            "\"ci\", \"{junit}\"",
            "prepare.step[0].run[2]",
        ),
        (
            "HOME = \"/tmp/home\"",
            "HOME = \"{database_url}\"",
            "prepare.step[0].environment.HOME",
        ),
        (
            "\"-h\", \"127.0.0.1\"",
            "\"-h\", \"{seed_url}\"",
            "service[0].health[2]",
        ),
        (
            "\"{seed_url}\"",
            "\"{database_url}\"",
            "data.step[0].environment.DATABASE_URL",
        ),
        ("/{database}\"", "/{seed_url}\"", "data.url"),
        (
            "TZ = \"UTC\"",
            "TZ = \"{seed_url}\"",
            "tests.suite[0].environment.TZ",
        ),
    ] {
        refused_at(&valid_with(from, to), at);
    }
    refused_at(
        &valid_with("/{database}\"", "/app\""),
        "data.url: must contain",
    );
    // `{database_url}` needs data.
    let no_data = edit(
        VALID,
        &VALID[VALID.find("[data]").expect("data")..VALID.find("[tests]").expect("tests")],
        "",
    );
    refused_at(
        &no_data,
        "tests.suite[0]: {database_url} needs a [data] table",
    );
    // Braces are escaped by doubling.
    let c = accepted(&valid_with(
        "\"ci\", \"--ignore-scripts\"",
        "\"ci\", \"--x={{y}}\"",
    ));
    assert_eq!(
        c.prepare.steps[0].run.args[1].literal().as_deref(),
        Some("--x={y}")
    );
    refused_at(
        &valid_with("\"ci\", \"--ignore-scripts\"", "\"ci\", \"--x={y\""),
        "prepare.step[0].run[2]",
    );
}

#[test]
fn argument_bounds() {
    let long = "a".repeat(4_096);
    accepted(&valid_with("\"--ignore-scripts\"", &format!("\"{long}\"")));
    refused_at(
        &valid_with("\"--ignore-scripts\"", &format!("\"{long}a\"")),
        "prepare.step[0].run[2]: 4097 bytes",
    );
    let many = |n: usize| {
        let args: Vec<String> = (1..n).map(|k| format!("\"a{k}\"")).collect();
        valid_with(
            "run = [\"/usr/local/bin/npm\", \"ci\", \"--ignore-scripts\"]",
            &format!("run = [\"/usr/local/bin/npm\", {}]", args.join(", ")),
        )
    };
    accepted(&many(64));
    refused_at(&many(65), "prepare.step[0].run: 65 entries");
    refused_at(
        &valid_with("\"--ignore-scripts\"", "\"a\\u0000b\""),
        "prepare.step[0].run[2]: contains NUL",
    );
}

#[test]
fn test_file_option_and_path_forms_refused() {
    let tests = accepted(VALID).tests;
    let file = |p: &str| RelativePath::parse(p).expect("a relative path");
    for leading in ["-x.test.ts", "--reporter=x.test.ts", "-"] {
        let got = single_test(&tests, &file(leading), "a");
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("option")),
            "{leading}: {got:?}"
        );
    }
    // What is not a `RelativePath` cannot be selected at all.
    for bad in [
        "/x.test.ts",
        "../x.test.ts",
        "a//b.test.ts",
        "./a.test.ts",
        "a/",
        "",
    ] {
        assert!(RelativePath::parse(bad).is_err(), "{bad}");
    }
    // `~/x` and `file:x` are literal file names.
    for literal in ["~/x.test.ts", "file:x.test.ts", "a/-b.test.ts"] {
        let (suite, values) = single_test(&tests, &file(literal), "a").expect(literal);
        assert_eq!(suite.name, "unit");
        assert_eq!(values.test_file.as_deref(), Some(literal));
    }
    for bad in ["", "a\nb", "a\0b"] {
        assert!(matches!(
            single_test(&tests, &file("a.test.ts"), bad),
            Err(ReplicaError::Selection { .. })
        ));
    }
}

#[test]
fn single_test_renders_whole_arguments() {
    let tests = accepted(VALID).tests;
    let file = RelativePath::parse("src/a b.test.ts").expect("valid");
    let (suite, values) = single_test(&tests, &file, "a > b (1)").expect("selected");
    let args: Vec<String> = suite
        .single
        .args
        .iter()
        .map(|a| a.render(&values).expect("rendered"))
        .collect();
    assert_eq!(
        args,
        [
            "run",
            "src/a b.test.ts",
            "-t",
            "^a > b \\(1\\)$",
            "--reporter=junit",
            "--outputFile.junit=/tmp/junit.xml"
        ]
    );
    let slots: Vec<Placeholder> = suite.single.args.iter().flat_map(|a| a.slots()).collect();
    assert_eq!(
        slots,
        [
            Placeholder::TestFile,
            Placeholder::TestNamePattern,
            Placeholder::Junit
        ]
    );
}

fn two_suites() -> Config {
    accepted(&valid_with(
        "[[tests.suite]]",
        &format!("{TIMEZONE_SUITE}[[tests.suite]]"),
    ))
}

#[test]
fn single_test_picks_first_matching_suite() {
    let tests = two_suites().tests;
    let pick = |p: &str| {
        let file = RelativePath::parse(p).expect("valid");
        single_test(&tests, &file, "x").map(|(s, _)| s.name.clone())
    };
    assert_eq!(pick("src/a.timezone.test.ts").as_deref(), Ok("timezone"));
    assert_eq!(pick("src/a.test.ts").as_deref(), Ok("unit"));
    assert_eq!(pick("src/a.test.tsx").as_deref(), Ok("unit"));
}

/// An earlier suite whose suffix a later suite's suffix ends with would
/// take every file of the later one, so its tests would run under the
/// wrong command and variables: refused, naming both suites. The other
/// order loads (review of #13 part 2, finding 5).
#[test]
fn earlier_suffix_must_not_shadow_a_later_suite() {
    // `.test.ts` (unit) before `.timezone.test.ts` (timezone): refused.
    let shadowed = format!("{VALID}\n\n{}", TIMEZONE_SUITE.trim_end());
    let detail = refused_at(&shadowed, "tests.suite[1].suffixes[0]");
    assert!(
        detail.contains("\"timezone\"") && detail.contains("\"unit\""),
        "{detail}"
    );
    assert!(detail.contains("\".test.ts\""), "{detail}");
    // The longer suffix first: both suites are reachable.
    let tests = two_suites().tests;
    assert_eq!(tests.suites[0].name, "timezone");
    // The same suffix in two suites, and a later suffix equal to the end
    // of one of several earlier ones.
    let same = format!(
        "{VALID}\n\n{}",
        TIMEZONE_SUITE
            .trim_end()
            .replace("[\".timezone.test.ts\"]", "[\".spec.ts\", \".test.tsx\"]")
    );
    let detail = refused_at(&same, "tests.suite[1].suffixes[1]");
    assert!(detail.contains("\".test.tsx\""), "{detail}");
    // A later suffix that only shares a tail with an earlier one, without
    // ending with it, loads.
    let apart = format!(
        "{VALID}\n\n{}",
        TIMEZONE_SUITE
            .trim_end()
            .replace("[\".timezone.test.ts\"]", "[\".test.mts\"]")
    );
    assert_eq!(accepted(&apart).tests.suites.len(), 2);
}

/// Every suite reads the one report at `tests.junit`, so each command must
/// be told to write it; a suite that is not would be judged on a report an
/// earlier suite or run left (review of #13 part 2, finding 1).
#[test]
fn suite_commands_must_carry_junit() {
    let baseline_args = "\"run\", \"--reporter=junit\", \"--outputFile.junit={junit}\"]";
    let single_args =
        "\"-t\", \"{test_name_pattern}\", \"--reporter=junit\", \"--outputFile.junit={junit}\"]";
    let detail = refused_at(
        &valid_with(baseline_args, "\"run\", \"--reporter=junit\"]"),
        "tests.suite[0].baseline",
    );
    assert!(detail.contains("{junit}"), "{detail}");
    refused_at(
        &valid_with(single_args, "\"-t\", \"{test_name_pattern}\"]"),
        "tests.suite[0].single",
    );
    // `{{junit}}` is a literal, not the placeholder.
    refused_at(
        &valid_with(baseline_args, "\"run\", \"--outputFile.junit={{junit}}\"]"),
        "tests.suite[0].baseline",
    );
    // In a later suite too.
    refused_at(
        &valid_with(
            "[[tests.suite]]",
            &format!(
                "{}[[tests.suite]]",
                TIMEZONE_SUITE.replace(
                    ", \"--reporter=junit\", \"--outputFile.junit={junit}\"]",
                    "]"
                )
            ),
        ),
        "tests.suite[0].baseline",
    );
    // A variable of the suite tells both commands: Node's test runner
    // reads its reporter options from `NODE_OPTIONS` (checked with Node
    // 22.22.2: the report is written at the destination given there).
    // The rule is a lint that the placeholder is there, not a proof that
    // the command writes the report: what keeps a suite from being judged
    // on an old report is the adapter's removal before every command
    // (ADR-058, D7) and the contract clause `missing-report-is-no-report`.
    let by_env = valid_with(
        "baseline = [\"/workspace/node_modules/.bin/vitest\", \"run\", \"--reporter=junit\", \"--outputFile.junit={junit}\"]",
        "baseline = [\"/usr/local/bin/node\", \"--test\"]",
    );
    let by_env = edit(
        &by_env,
        "single = [\"/workspace/node_modules/.bin/vitest\", \"run\", \"{test_file}\", \"-t\", \"{test_name_pattern}\", \"--reporter=junit\", \"--outputFile.junit={junit}\"]",
        "single = [\"/usr/local/bin/node\", \"--test\", \"--test-name-pattern\", \"{test_name_pattern}\", \"{test_file}\"]",
    );
    let by_env = edit(
        &by_env,
        "exclude_arm64 = [\"--exclude\", \"src/flaky.test.ts\"]",
        "exclude_arm64 = [\"--test-skip-pattern\", \"^flaky$\"]",
    );
    let by_env = edit(
        &by_env,
        "TZ = \"UTC\",",
        "TZ = \"UTC\", NODE_OPTIONS = \"--test-reporter=junit --test-reporter-destination={junit}\",",
    );
    accepted(&by_env);
}

#[test]
fn single_test_needs_a_suite() {
    let tests = accepted(VALID).tests;
    for p in [
        "src/a.spec.ts",
        "src/a.test.ts.bak",
        "src/a.test.js",
        "test.ts",
    ] {
        let file = RelativePath::parse(p).expect("valid");
        assert!(
            matches!(
                single_test(&tests, &file, "x"),
                Err(ReplicaError::Selection { .. })
            ),
            "{p}"
        );
    }
}

fn tc(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
        failures: crate::junit::failures_for(outcome),
    }
}

fn output(suite: &str, status: ExitStatus, cases: Option<&[TestCase]>) -> SuiteOutput {
    SuiteOutput {
        suite: String::from(suite),
        status,
        report: cases.map(|c| write_vitest_shape(c).into_bytes()),
        refusals: Refusals::none(),
    }
}

fn passing(n: usize) -> Vec<TestCase> {
    (0..n)
        .map(|k| tc("src/a.test.ts", &format!("case {k}"), CaseOutcome::Passed))
        .collect()
}

fn single_of(
    cases: &[TestCase],
    status: ExitStatus,
) -> Result<boneli_app::TestReport, ReplicaError> {
    let tests = accepted(VALID).tests;
    let file = RelativePath::parse("src/a.test.ts").expect("valid");
    single(&tests, &file, "adds", output("unit", status, Some(cases)))
}

#[test]
fn single_test_refuses_foreign_cases() {
    let asked = tc("src/a.test.ts", "adds", CaseOutcome::Passed);
    for foreign in [
        tc("src/a.test.tsx", "adds", CaseOutcome::Passed),
        tc("src/a.test.ts", "adds more", CaseOutcome::Passed),
        tc("src/a.test.ts", "Adds", CaseOutcome::Passed),
        tc("other/src/a.test.ts", "adds", CaseOutcome::Passed),
    ] {
        let got = single_of(&[asked.clone(), foreign.clone()], ExitStatus::Code(0));
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("not selected")),
            "{foreign:?}: {got:?}"
        );
    }
}

/// vitest's name filter (`-t`) marks every other case of the file as
/// skipped, and its `junit` reporter writes them (vitest 4.1.8, measured on
/// Cal.diy in a pod, part 4 of #13): they are the report of a single test,
/// not foreign cases. A neighbour that is not skipped ran, and a report
/// of skipped neighbours only holds no case of the selection.
#[test]
fn single_test_takes_skipped_neighbours() {
    let asked = tc("src/a.test.ts", "adds", CaseOutcome::Passed);
    let neighbours = [
        tc("src/a.test.ts", "subtracts", CaseOutcome::Skipped),
        tc("src/a.test.ts", "dates > adds", CaseOutcome::Skipped),
        tc("src/a.test.tsx", "renders", CaseOutcome::Skipped),
    ];
    let mut cases = vec![neighbours[0].clone(), asked.clone()];
    cases.extend(neighbours[1..].iter().cloned());
    let got = single_of(&cases, ExitStatus::Code(0)).expect("the selection with neighbours");
    assert!(got.green, "{got:?}");
    assert_eq!(got.runs[0].cases, cases, "the report is kept whole");
    // The selected case skipped or failed is still not green.
    for outcome in [CaseOutcome::Skipped, CaseOutcome::Failed] {
        let mut cases = cases.clone();
        cases[1] = tc(&cases[1].file, &cases[1].name, outcome);
        let status = if outcome == CaseOutcome::Failed {
            ExitStatus::Code(1)
        } else {
            ExitStatus::Code(0)
        };
        let got = single_of(&cases, status).expect("judged");
        assert!(!got.green, "{outcome:?}: {got:?}");
    }
    // Skipped neighbours alone: no case of the selection.
    let got = single_of(&neighbours, ExitStatus::Code(0));
    assert!(
        matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("only skipped")),
        "{got:?}"
    );
    // A neighbour that ran, whatever its outcome, is refused.
    for outcome in [
        CaseOutcome::Passed,
        CaseOutcome::Failed,
        CaseOutcome::Errored,
    ] {
        let mut cases = cases.clone();
        cases[0] = tc(&cases[0].file, &cases[0].name, outcome);
        let got = single_of(&cases, ExitStatus::Code(0));
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("not skipped")),
            "{outcome:?}: {got:?}"
        );
    }
}

#[test]
fn empty_selection_is_never_green() {
    for status in [ExitStatus::Code(0), ExitStatus::Code(1)] {
        let got = single_of(&[], status);
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("no case")),
            "{status:?}: {got:?}"
        );
    }
    // A run that left no report and timed out is not green either.
    let tests = accepted(VALID).tests;
    let file = RelativePath::parse("src/a.test.ts").expect("valid");
    let got = single(
        &tests,
        &file,
        "adds",
        output("unit", ExitStatus::TimedOut, None),
    )
    .expect("a report of the timed-out run");
    assert!(!got.green && got.runs[0].cases.is_empty());
}

#[test]
fn single_case_report() {
    let one = [tc("src/a.test.ts", "adds", CaseOutcome::Passed)];
    let got = single_of(&one, ExitStatus::Code(0)).expect("one case");
    assert!(got.green);
    assert_eq!(got.runs[0].cases, one);
    // Duplicates of the one case (`test.each`) all count and must all pass.
    let twice = [
        one[0].clone(),
        tc("src/a.test.ts", "adds", CaseOutcome::Failed),
    ];
    assert!(
        !single_of(&twice, ExitStatus::Code(1))
            .expect("judged")
            .green
    );
    // A skipped case is no pass.
    let skipped = [tc("src/a.test.ts", "adds", CaseOutcome::Skipped)];
    assert!(
        !single_of(&skipped, ExitStatus::Code(0))
            .expect("judged")
            .green
    );
    // Exit 0 with a failing case is not green; exit 1 with a passing one
    // contradicts.
    let failed = [tc("src/a.test.ts", "adds", CaseOutcome::Failed)];
    assert!(
        !single_of(&failed, ExitStatus::Code(0))
            .expect("judged")
            .green
    );
    assert!(matches!(
        single_of(&one, ExitStatus::Code(1)),
        Err(ReplicaError::NoReport { .. })
    ));
}

// ------------------------------------------- Node's file failure (D15)

/// The selected file of the Node shapes below.
const PLANT_FILE: &str = "test/boneli-plant.test.js";
/// The selected case of the Node shapes below.
const UNHANDLED: &str = "boneli plant unhandled";

/// One case of a report in Node 22's `junit` layout: `classname="test"`
/// and no `file`, unless `file` is not empty.
fn node_case(file: &str, name: &str, outcome: CaseOutcome) -> String {
    let file = if file.is_empty() {
        String::new()
    } else {
        format!(" file=\"{file}\"")
    };
    let body = match outcome {
        CaseOutcome::Passed => "",
        CaseOutcome::Failed => {
            "<failure type=\"testCodeFailure\" message=\"test failed\">test failed</failure>"
        }
        CaseOutcome::Errored => "<error message=\"boom\">boom</error>",
        CaseOutcome::Skipped => "<skipped type=\"skipped\" message=\"true\"/>",
    };
    format!("\t<testcase name=\"{name}\" time=\"0.1\" classname=\"test\"{file}>{body}</testcase>\n")
}

/// A Node 22 report of `cases`, each `(file, name, outcome)`.
fn node_report(cases: &[(&str, &str, CaseOutcome)]) -> Vec<u8> {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<testsuites>\n");
    for (file, name, outcome) in cases {
        out.push_str(&node_case(file, name, *outcome));
    }
    out.push_str("</testsuites>\n");
    out.into_bytes()
}

/// `single` of `name` in `file` over a Node report of `cases`.
fn node_single(
    file: &str,
    name: &str,
    cases: &[(&str, &str, CaseOutcome)],
    exit: i32,
) -> Result<boneli_app::TestReport, ReplicaError> {
    let tests = accepted(VALID).tests;
    let file = RelativePath::parse(file).expect("valid");
    single(
        &tests,
        &file,
        name,
        SuiteOutput {
            suite: String::from("unit"),
            status: ExitStatus::Code(exit),
            report: Some(node_report(cases)),
            refusals: Refusals::none(),
        },
    )
}

/// The verdict is a report that is not green, every case kept.
fn reported_not_green(got: &Result<boneli_app::TestReport, ReplicaError>, cases: usize) {
    match got {
        Ok(report) => {
            assert!(!report.green, "{report:?}");
            assert_eq!(report.runs[0].cases.len(), cases, "{report:?}");
        }
        Err(e) => panic!("expected a report that is not green, got {e:?}"),
    }
}

fn is_selection(got: &Result<boneli_app::TestReport, ReplicaError>, why: &str) -> bool {
    matches!(got, Err(ReplicaError::Selection { detail }) if detail.contains(why))
}

/// Node 22's report of an unhandled error of the selected file under its
/// name filter (ADR-072, D15): the selected case passed and a failed case
/// named after the file, both without a file, exit 1. A report that is not
/// green, both cases kept; so with exit 0, an errored file case, two file
/// cases, and every name form ADR-065 D1 reads as the file. A file case
/// that passed beside the selection stays `Selection`.
#[test]
fn single_takes_the_failed_file_case() {
    use CaseOutcome::{Errored, Failed, Passed};
    let selected = ("", UNHANDLED, Passed);
    let shape = [selected, ("", PLANT_FILE, Failed)];
    let got = node_single(PLANT_FILE, UNHANDLED, &shape, 1);
    reported_not_green(&got, 2);
    let report = got.expect("reported");
    assert_eq!(report.count(Passed), 1, "{report:?}");
    assert_eq!(report.count(Failed), 1, "{report:?}");
    assert_eq!(report.runs[0].cases[1].name, PLANT_FILE);
    // Exit 0 keeps it not green: no failure anywhere is part of green.
    reported_not_green(&node_single(PLANT_FILE, UNHANDLED, &shape, 0), 2);
    reported_not_green(
        &node_single(
            PLANT_FILE,
            UNHANDLED,
            &[selected, ("", PLANT_FILE, Errored)],
            1,
        ),
        2,
    );
    reported_not_green(
        &node_single(
            PLANT_FILE,
            UNHANDLED,
            &[
                selected,
                ("", PLANT_FILE, Failed),
                ("", "/workspace/test/boneli-plant.test.js", Failed),
            ],
            1,
        ),
        3,
    );
    for name in ["../test/boneli-plant.test.js", "boneli-plant.test.js"] {
        reported_not_green(
            &node_single(PLANT_FILE, UNHANDLED, &[selected, ("", name, Failed)], 1),
            2,
        );
    }
    // A file case that did not fail is no failure of the file.
    let got = node_single(
        PLANT_FILE,
        UNHANDLED,
        &[selected, ("", PLANT_FILE, Passed)],
        0,
    );
    assert!(is_selection(&got, "not skipped"), "{got:?}");
}

/// Names that only look like the file's are another case that ran:
/// `Selection`, never admitted.
#[test]
fn single_file_case_look_alikes_are_selection() {
    let selected = ("", UNHANDLED, CaseOutcome::Passed);
    for name in [
        "test/boneli-plant.te\u{455}t.js",
        "test/boneli-plant.test.js ",
        "test/boneli-\u{200B}plant.test.js",
        "test/boneli-plant.test.js\u{a0}",
        "",
    ] {
        let got = node_single(
            PLANT_FILE,
            UNHANDLED,
            &[selected, ("", name, CaseOutcome::Failed)],
            1,
        );
        assert!(is_selection(&got, "not skipped"), "{name:?}: {got:?}");
    }
}

/// The file case alone, as a file that did not load leaves it, holds no
/// case of the selection.
#[test]
fn single_file_case_alone_is_selection() {
    for outcome in [CaseOutcome::Failed, CaseOutcome::Errored] {
        let got = node_single(PLANT_FILE, UNHANDLED, &[("", PLANT_FILE, outcome)], 1);
        assert!(is_selection(&got, "holds no case of it"), "{got:?}");
    }
}

/// The env builder types this refusal by its text alone (#290, ADR-096
/// D8): `boneli_app::single_refusal_of_file_failure` must give, byte for
/// byte, the detail `single` gives a report of skipped cases and the
/// file's own failure, for the planted names in both report forms and for
/// a name and a file the verdict escapes; a report of skipped cases alone,
/// or of no case, gives another text.
#[test]
fn file_failed_alone_is_the_verdicts_text() {
    use CaseOutcome::{Errored, Failed, Skipped};
    let name_long = format!("{UNHANDLED} {}", "x".repeat(60));
    for name in [
        UNHANDLED,
        " boneli plant unhandled",
        "a\tb\"c",
        name_long.as_str(),
    ] {
        for cases in [
            vec![("", PLANT_FILE, Failed)],
            vec![("", PLANT_FILE, Errored)],
            vec![("", "other", Skipped), ("", PLANT_FILE, Failed)],
        ] {
            let got = node_single(PLANT_FILE, name, &cases, 1);
            let want = boneli_app::single_refusal_of_file_failure(PLANT_FILE, name);
            assert!(
                matches!(&got, Err(ReplicaError::Selection { detail }) if *detail == want),
                "{name:?} {cases:?}: {got:?}"
            );
        }
        for cases in [vec![("", "other", Skipped)], vec![]] {
            let got = node_single(PLANT_FILE, name, &cases, 1);
            let want = boneli_app::single_refusal_of_file_failure(PLANT_FILE, name);
            assert!(
                matches!(&got, Err(ReplicaError::Selection { detail }) if *detail != want),
                "{name:?} {cases:?}: {got:?}"
            );
        }
    }
}

/// Another file's failure beside the selection is a case that ran outside
/// it, by its name or by its file attribute.
#[test]
fn single_refuses_another_files_failure() {
    let selected = ("", UNHANDLED, CaseOutcome::Passed);
    for other in [
        ("", "test/other.test.js", CaseOutcome::Failed),
        (
            "test/other.test.js",
            "test/other.test.js",
            CaseOutcome::Failed,
        ),
        ("test/other.test.js", PLANT_FILE, CaseOutcome::Failed),
    ] {
        let got = node_single(PLANT_FILE, UNHANDLED, &[selected, other], 1);
        assert!(is_selection(&got, "not skipped"), "{other:?}: {got:?}");
    }
}

/// Under a selected file with a glob character a case with no file may
/// come from any file the runner matched (Node's rule, ADR-058 D6): the
/// failed file case stays `Selection`, also beside a selected case that
/// names its file.
#[test]
fn single_file_case_under_a_glob_name_is_selection() {
    let glob = "test/[x].test.js";
    for selected in [
        ("", UNHANDLED, CaseOutcome::Passed),
        (glob, UNHANDLED, CaseOutcome::Passed),
    ] {
        let got = node_single(
            glob,
            UNHANDLED,
            &[selected, ("", glob, CaseOutcome::Failed)],
            1,
        );
        assert!(is_selection(&got, "not skipped"), "{selected:?}: {got:?}");
    }
}

/// A single command that ignores its name pattern runs the whole file:
/// the pass case's single holds the fail, flaky and snapshot cases,
/// failed, with or without a failed file case. `Selection`, so J5 is
/// unsound.
#[test]
fn single_still_refuses_a_whole_file_run() {
    use CaseOutcome::{Failed, Passed};
    let whole = [
        ("", "boneli plant pass", Passed),
        ("", "boneli plant fail", Failed),
        ("", "boneli plant flaky", Failed),
        ("", "boneli plant snapshot", Failed),
    ];
    let mut with_file = whole.to_vec();
    with_file.push(("", PLANT_FILE, Failed));
    for cases in [whole.to_vec(), with_file] {
        let got = node_single(PLANT_FILE, "boneli plant pass", &cases, 1);
        assert!(is_selection(&got, "not skipped"), "{got:?}");
    }
}

/// vitest's report of the same file: the case passed and nothing else,
/// exit 1 (ADR-071 D3's probe). The exit and the report disagree:
/// `NoReport`, which J5 already reads as surfaced.
#[test]
fn single_vitest_unhandled_is_no_report() {
    let cases = [tc(
        "src/boneli-plant.test.ts",
        UNHANDLED,
        CaseOutcome::Passed,
    )];
    let tests = accepted(VALID).tests;
    let file = RelativePath::parse("src/boneli-plant.test.ts").expect("valid");
    let got = single(
        &tests,
        &file,
        UNHANDLED,
        output("unit", ExitStatus::Code(1), Some(&cases)),
    );
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
        "{got:?}"
    );
}

/// `single` before ADR-072 D15, kept as the oracle of
/// [`single_green_set_unchanged`]: every unselected case must be skipped.
fn old_single(
    file: &str,
    name: &str,
    cases: &[(&str, &str, CaseOutcome)],
    exit: i32,
) -> Result<boneli_app::TestReport, ReplicaError> {
    use crate::template::escape_for_detail;
    let tests = accepted(VALID).tests;
    let status = ExitStatus::Code(exit);
    let cases = crate::junit::read(&node_report(cases), tests.report_bytes).expect("parses");
    let selection = |detail: String| Err(ReplicaError::Selection { detail });
    if cases.is_empty() {
        return selection(format!(
            "the report of {:?} in {:?} holds no case",
            escape_for_detail(name),
            file
        ));
    }
    let of_file = |c: &TestCase| {
        if c.file.is_empty() {
            !file.contains(crate::verdict::GLOB_CHARACTERS)
        } else {
            c.file == file
        }
    };
    let selected = |c: &TestCase| of_file(c) && c.name == name;
    if let Some(other) = cases
        .iter()
        .find(|c| !selected(c) && c.outcome != CaseOutcome::Skipped)
    {
        return selection(format!(
            "the report holds the case {:?} in {:?}, which was not selected and not skipped",
            escape_for_detail(&other.name),
            escape_for_detail(&other.file)
        ));
    }
    if !cases.iter().any(selected) {
        return selection(format!(
            "the report of {:?} in {:?} holds no case of it, only skipped ones",
            escape_for_detail(name),
            file
        ));
    }
    let failure = |c: &TestCase| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored);
    if status == ExitStatus::Code(tests.failure_exit) && !cases.iter().any(failure) {
        return Err(ReplicaError::NoReport {
            detail: format!(
                "suite {:?} exited with the failure code {} but its report holds no failed or \
                 errored case: the exit status and the report disagree",
                "unit", tests.failure_exit
            ),
            origin: boneli_app::FaultOrigin::Workload,
        });
    }
    let green = status == ExitStatus::Code(0)
        && cases
            .iter()
            .filter(|c| selected(c))
            .all(|c| c.outcome == CaseOutcome::Passed);
    Ok(boneli_app::TestReport {
        runs: vec![boneli_app::SuiteRun {
            suite: String::from("unit"),
            status,
            cases,
            refusals: Refusals::none(),
        }],
        green,
    })
}

/// ADR-072 D15 changes no green verdict: over 4 selected outcomes × 9
/// neighbours × 3 exits = 108 Node reports, green is the same as under
/// the old rule in all of them; the result changes in exactly the 4 × 2 ×
/// 3 = 24 whose neighbour is a failed or errored file case, each from
/// `Selection` to a report that is not green, and the other 84 are
/// identical.
#[test]
fn single_green_set_unchanged() {
    use CaseOutcome::{Errored, Failed, Passed, Skipped};
    let outcomes = [Passed, Failed, Errored, Skipped];
    let neighbours: [Option<(&str, &str, CaseOutcome)>; 9] = [
        None,
        Some(("", "neighbour", Skipped)),
        Some(("", "neighbour", Passed)),
        Some(("", "neighbour", Failed)),
        Some(("", PLANT_FILE, Passed)),
        Some(("", PLANT_FILE, Failed)),
        Some(("", PLANT_FILE, Errored)),
        Some(("", PLANT_FILE, Skipped)),
        Some(("test/other.test.js", "other", Failed)),
    ];
    let (mut rows, mut changed) = (0, 0);
    for outcome in outcomes {
        for neighbour in neighbours {
            for exit in [0, 1, 2] {
                rows += 1;
                let mut cases = vec![("", UNHANDLED, outcome)];
                cases.extend(neighbour);
                let new = node_single(PLANT_FILE, UNHANDLED, &cases, exit);
                let old = old_single(PLANT_FILE, UNHANDLED, &cases, exit);
                let green = |r: &Result<boneli_app::TestReport, ReplicaError>| {
                    r.as_ref().is_ok_and(|r| r.green)
                };
                assert_eq!(green(&new), green(&old), "{cases:?} exit {exit}");
                let file_failure = neighbour.is_some_and(|(_, name, o)| {
                    name == PLANT_FILE && matches!(o, Failed | Errored)
                });
                if file_failure {
                    changed += 1;
                    assert!(is_selection(&old, "not skipped"), "{cases:?}: {old:?}");
                    reported_not_green(&new, cases.len());
                } else {
                    assert_eq!(new, old, "{cases:?} exit {exit}");
                }
            }
        }
    }
    assert_eq!((rows, changed), (108, 24));
}

/// The fixture with another minimum of passing cases for its one suite.
fn tests_with_min(min: u64) -> crate::config::Tests {
    accepted(&valid_with(
        "min_passed = 100",
        &format!("min_passed = {min}"),
    ))
    .tests
}

#[test]
fn baseline_min_passed_inclusive() {
    let tests = tests_with_min(5_000);
    let run = |n: usize| {
        baseline(
            &tests,
            vec![output("unit", ExitStatus::Code(0), Some(&passing(n)))],
        )
        .expect("judged")
    };
    assert!(!run(4_999).green);
    let at = run(5_000);
    assert!(at.green);
    assert_eq!(at.count(CaseOutcome::Passed), 5_000);
    // Skipped cases do not count.
    let mut cases = passing(4_999);
    cases.push(tc("src/a.test.ts", "skip", CaseOutcome::Skipped));
    let got = baseline(
        &tests,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    )
    .expect("judged");
    assert!(!got.green);
}

#[test]
fn exit_outside_the_rule_is_never_green() {
    let tests = tests_with_min(50);
    let cases = passing(50);
    for status in [
        ExitStatus::Code(2),
        ExitStatus::Code(-1),
        ExitStatus::Code(137),
        ExitStatus::Signal(9),
        ExitStatus::Signal(15),
        ExitStatus::TimedOut,
    ] {
        for report in [Some(&cases[..]), None] {
            let got = baseline(&tests, vec![output("unit", status, report)]).expect("judged");
            assert!(!got.green, "{status:?} {}", report.is_some());
        }
    }
    // A judged exit without a readable report is NoReport.
    for status in [ExitStatus::Code(0), ExitStatus::Code(1)] {
        let got = baseline(&tests, vec![output("unit", status, None)]);
        assert!(
            matches!(got, Err(ReplicaError::NoReport { .. })),
            "{status:?}"
        );
        let mut cut = output("unit", status, Some(&cases));
        if let Some(r) = cut.report.as_mut() {
            r.truncate(r.len() - 1);
        }
        let got = baseline(&tests, vec![cut]);
        assert!(
            matches!(got, Err(ReplicaError::NoReport { .. })),
            "{status:?}"
        );
    }
    // A report over report_bytes is not read.
    let small = accepted(&valid_with("report_bytes = 33554432", "report_bytes = 10")).tests;
    let got = baseline(
        &small,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    );
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("report_bytes")),
        "{got:?}"
    );
}

fn flaky(outcome: CaseOutcome) -> TestCase {
    tc("src/flaky.test.ts", "flaky > sometimes", outcome)
}

/// No failed or errored case is ever tolerated: under the failure code
/// and under exit 0 alike, a baseline with one is not green, however far
/// above its minimum it is (review run 2 of #13 part 2, finding N2).
#[test]
fn a_failed_case_is_never_green() {
    let tests = tests_with_min(100);
    for outcome in [CaseOutcome::Failed, CaseOutcome::Errored] {
        let mut cases = passing(1_000);
        cases.push(flaky(outcome));
        for status in [ExitStatus::Code(1), ExitStatus::Code(0)] {
            let got = baseline(&tests, vec![output("unit", status, Some(&cases))]).expect("judged");
            assert!(!got.green, "{outcome:?} {status:?}");
            assert_eq!(got.count(outcome), 1);
        }
    }
}

/// Node 22.22.2's `junit` reporter for a run with a failing test and a
/// test that throws after its passing subtest: the parent is written as
/// a suite with `failures="0"`, its own failure only in a comment; the
/// run exits with 1. Measured in review run 2 of #13 and again for this
/// change; stack traces shortened.
const NODE_PARENT_FAILS: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<testsuites>
\t<testcase name=\"ok 0\" time=\"0.002167\" classname=\"test\"/>
\t<testcase name=\"flaky\" time=\"0.000422\" classname=\"test\" failure=\"another failure\">
\t\t<failure type=\"testCodeFailure\" message=\"another failure\">
[Error [ERR_TEST_FAILURE]: another failure]
\t\t</failure>
\t</testcase>
\t<testsuite name=\"parent\" time=\"0.000823\" disabled=\"0\" errors=\"0\" tests=\"1\" failures=\"0\" skipped=\"0\" hostname=\"pod\">
\t\t<testcase name=\"child ok\" time=\"0.000226\" classname=\"test\"/>
\t</testsuite>
\t<!-- tests 4 -->
\t<!-- suites 0 -->
\t<!-- pass 2 -->
\t<!-- fail 2 -->
</testsuites>
";

/// The same reporter for a run with a failing test and an exception
/// thrown by a timer after the tests: the exception is only a comment.
/// Exit 1.
const NODE_UNCAUGHT: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<testsuites>
\t<testcase name=\"ok 0\" time=\"0.002295\" classname=\"test\"/>
\t<testcase name=\"flaky\" time=\"0.000436\" classname=\"test\" failure=\"another failure\">
\t\t<failure type=\"testCodeFailure\" message=\"another failure\">
[Error [ERR_TEST_FAILURE]: another failure]
\t\t</failure>
\t</testcase>
\t<testcase name=\"schedules\" time=\"0.000684\" classname=\"test\"/>
\t<!-- Error: Test \"schedules\" generated asynchronous activity after the test ended. This activity created the error \"Error: uncaught after the tests\" and would have caused the test to fail, but instead triggered an uncaughtException event. -->
\t<!-- tests 3 -->
\t<!-- pass 2 -->
\t<!-- fail 1 -->
</testsuites>
";

/// The three shapes in which the measured reporters hide a failure behind
/// another failing test (review run 2 of #13, finding N2: Node 22.22.2's
/// failing parent of a passing subtest and its uncaught exception after
/// the tests, vitest 3.2.7's unhandled rejection written as a passed
/// case). Each exits 1, so none is green, and with the other failure
/// gone each is the contradiction "disagree", never a pass.
#[test]
fn measured_hidden_failures_are_never_green() {
    let tests = tests_with_min(1);
    let judge = |report: String| {
        baseline(
            &tests,
            vec![SuiteOutput {
                suite: String::from("unit"),
                status: ExitStatus::Code(1),
                report: Some(report.into_bytes()),
                refusals: Refusals::none(),
            }],
        )
    };
    let mut leaks = passing(3);
    leaks.push(tc("src/a.test.ts", "flaky", CaseOutcome::Failed));
    leaks.push(tc("src/a.test.ts", "leaks", CaseOutcome::Passed));
    for (shape, report) in [
        ("node parent", String::from(NODE_PARENT_FAILS)),
        ("node uncaught", String::from(NODE_UNCAUGHT)),
        ("vitest rejection", write_vitest_shape(&leaks)),
    ] {
        let got = judge(report.clone()).expect("judged");
        assert!(!got.green, "{shape}: {got:?}");
        assert_eq!(got.count(CaseOutcome::Failed), 1, "{shape}");
        // Without the other failing test the report holds no failure for
        // the failure code: a contradiction.
        let alone = if shape == "vitest rejection" {
            leaks.retain(|c| c.name != "flaky");
            write_vitest_shape(&leaks)
        } else {
            let start = report.find("\t<testcase name=\"flaky\"").expect("flaky");
            let end = start + report[start..].find("</testcase>\n").expect("end") + 12;
            format!("{}{}", &report[..start], &report[end..])
        };
        let got = judge(alone);
        assert!(
            matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
            "{shape}: {got:?}"
        );
    }
}

/// The suite counts are a consistency check of the report: a suite that
/// counts more failures and errors than its failed and errored cases is
/// refused (`NoReport` under a judged exit, unread and not green under any
/// other), a smaller count passes.
#[test]
fn suite_counts_above_the_cases_are_refused() {
    let tests = tests_with_min(100);
    let mut cases = passing(100);
    cases.push(flaky(CaseOutcome::Failed));
    let honest = write_vitest_shape(&cases);
    let got = baseline(
        &tests,
        vec![SuiteOutput {
            suite: String::from("unit"),
            status: ExitStatus::Code(1),
            report: Some(honest.clone().into_bytes()),
            refusals: Refusals::none(),
        }],
    )
    .expect("judged");
    assert!(!got.green && got.count(CaseOutcome::Failed) == 1);
    // The root counts one error more than its cases hold.
    let more = honest.replacen("errors=\"0\"", "errors=\"1\"", 1);
    assert_ne!(more, honest);
    for status in [ExitStatus::Code(1), ExitStatus::Code(0)] {
        let got = baseline(
            &tests,
            vec![SuiteOutput {
                suite: String::from("unit"),
                status,
                report: Some(more.clone().into_bytes()),
                refusals: Refusals::none(),
            }],
        );
        assert!(
            matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("outside every case")),
            "{status:?}: {got:?}"
        );
    }
    // A signal leaves it unread and not green.
    let got = baseline(
        &tests,
        vec![SuiteOutput {
            suite: String::from("unit"),
            status: ExitStatus::Signal(9),
            report: Some(more.into_bytes()),
            refusals: Refusals::none(),
        }],
    )
    .expect("judged");
    assert!(!got.green && got.runs[0].cases.is_empty());
}

#[test]
fn exit_status_and_report_disagree() {
    let tests = tests_with_min(50);
    let mut cases = passing(50);
    // Exit 1 with every case passed: a contradiction, never a pass.
    let got = baseline(
        &tests,
        vec![output("unit", ExitStatus::Code(1), Some(&cases))],
    );
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
        "{got:?}"
    );
    // Exit 0 with a failure: not green.
    cases.push(tc("src/a.test.ts", "broken", CaseOutcome::Failed));
    let got = baseline(
        &tests,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    )
    .expect("judged");
    assert!(!got.green);
}

/// The exclusion arguments of an architecture are appended to the
/// baseline on that architecture only; they are literal, bounded with the
/// baseline, and never reach the single-test command.
#[test]
fn exclusion_arguments_per_architecture() {
    let c = accepted(VALID);
    let suite = &c.tests.suites[0];
    let values = crate::template::Values {
        junit: Some(String::from("/tmp/junit.xml")),
        ..crate::template::Values::default()
    };
    let render = |arch| -> Vec<String> {
        let argv = suite.baseline_on(arch);
        assert_eq!(argv.program, suite.baseline.program);
        argv.args
            .iter()
            .map(|a| a.render(&values).expect("rendered"))
            .collect()
    };
    let plain = [
        "run",
        "--reporter=junit",
        "--outputFile.junit=/tmp/junit.xml",
    ];
    assert_eq!(render(Arch::Amd64), plain);
    let mut arm = plain.to_vec();
    arm.extend(["--exclude", "src/flaky.test.ts"]);
    assert_eq!(render(Arch::Arm64), arm);
    assert!(
        !suite
            .single
            .args
            .iter()
            .any(|a| a.literal().as_deref() == Some("--exclude"))
    );
    // Both architectures; a literal brace is written doubled, as anywhere.
    let both = accepted(
        &valid_with(
            EXCLUSION,
            "exclude_amd64 = [\"--exclude\", \"src/{{a,b}}.test.ts\"]\n\
         excluded_files_amd64 = [\"src/a.test.ts\", \"src/b.test.ts\"]\n\
         exclude_arm64 = [\"--exclude\", \"src/c.test.ts\"]\n\
         excluded_files_arm64 = [\"src/c.test.ts\"]\n",
        )
        .replacen("max_live_copies = 4", "max_live_copies = 5", 1),
    );
    let s = &both.tests.suites[0];
    let last = |arch| {
        s.baseline_on(arch)
            .args
            .last()
            .and_then(crate::template::Template::literal)
    };
    assert_eq!(last(Arch::Amd64).as_deref(), Some("src/{a,b}.test.ts"));
    assert_eq!(last(Arch::Arm64).as_deref(), Some("src/c.test.ts"));
    // Refused: an empty list, a placeholder, a lone brace, a non-string,
    // and more arguments than one command holds with the baseline's 4.
    let at = "tests.suite[0].exclude_arm64";
    for bad in [
        "[]",
        "[\"--exclude\", \"{junit}\"]",
        "[\"{test_file}\"]",
        "[\"src/{a,b}.test.ts\"]",
        "[1]",
        "\"--exclude\"",
    ] {
        refused_at(
            &valid_with("[\"--exclude\", \"src/flaky.test.ts\"]", bad),
            at,
        );
    }
    let many = |n: usize| {
        let args: Vec<String> = (0..n).map(|k| format!("\"a{k}\"")).collect();
        valid_with(
            "[\"--exclude\", \"src/flaky.test.ts\"]",
            &format!("[{}]", args.join(", ")),
        )
    };
    assert_eq!(accepted(&many(60)).tests.suites[0].exclude[1].len(), 60);
    let detail = refused_at(&many(61), at);
    assert!(detail.contains("1 to 60"), "{detail}");
}

#[test]
fn baseline_needs_every_suite_in_order() {
    let config = two_suites();
    let cases = passing(100);
    let got = baseline(
        &config.tests,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    );
    assert!(matches!(got, Err(ReplicaError::Failed { .. })), "{got:?}");
    let zone = [
        tc("src/a.timezone.test.ts", "dst", CaseOutcome::Passed),
        tc("src/a.timezone.test.ts", "utc", CaseOutcome::Passed),
    ];
    let got = baseline(
        &config.tests,
        vec![
            output("unit", ExitStatus::Code(0), Some(&cases)),
            output("timezone", ExitStatus::Code(0), Some(&zone)),
        ],
    );
    assert!(matches!(got, Err(ReplicaError::Failed { .. })), "{got:?}");
    let got = baseline(
        &config.tests,
        vec![
            output("timezone", ExitStatus::Code(0), Some(&zone)),
            output("unit", ExitStatus::Code(0), Some(&cases)),
        ],
    )
    .expect("judged");
    assert!(got.green);
    assert_eq!(got.runs.len(), 2);
}

/// Every suite is judged against its own minimum, at least 1: a suite
/// with no case, with every case skipped (what vitest 3.2.7 writes, with
/// exit 0, for `describe.skipIf` on a missing variable and for
/// `-t '^nomatch$'` in the command; review run 2 of #13, finding N1) or
/// with one pass among many skips under a minimum of 2 is not green,
/// though the other suite passes far more than both minimums together.
#[test]
fn suite_below_its_minimum_is_never_green() {
    let config = two_suites();
    assert_eq!(config.tests.suites[0].min_passed, 2);
    let cases = passing(1_000);
    let skipped = |n: usize| -> Vec<TestCase> {
        (0..n)
            .map(|k| {
                tc(
                    "src/a.timezone.test.ts",
                    &format!("skip {k}"),
                    CaseOutcome::Skipped,
                )
            })
            .collect()
    };
    let with_passes = |p: usize| {
        let mut zone = skipped(300);
        for k in 0..p {
            zone.push(tc(
                "src/a.timezone.test.ts",
                &format!("pass {k}"),
                CaseOutcome::Passed,
            ));
        }
        zone
    };
    for (shape, zone, green) in [
        ("no case", Vec::new(), false),
        ("all skipped", skipped(300), false),
        ("one pass", with_passes(1), false),
        ("two passes", with_passes(2), true),
    ] {
        let got = baseline(
            &config.tests,
            vec![
                output("timezone", ExitStatus::Code(0), Some(&zone)),
                output("unit", ExitStatus::Code(0), Some(&cases)),
            ],
        )
        .expect("judged");
        assert_eq!(got.green, green, "{shape}: {got:?}");
    }
    // The other suite below its own minimum: not green, though the total
    // is far above the sum of both.
    let zone = with_passes(500);
    let got = baseline(
        &config.tests,
        vec![
            output("timezone", ExitStatus::Code(0), Some(&zone)),
            output("unit", ExitStatus::Code(0), Some(&passing(99))),
        ],
    )
    .expect("judged");
    assert!(!got.green);
    // A single suite with no case is not green either.
    let got = baseline(
        &tests_with_min(1),
        vec![output("unit", ExitStatus::Code(0), Some(&[]))],
    )
    .expect("judged");
    assert!(!got.green);
}

/// The verdict does not lean on the loader: a `Tests` built by hand with
/// no suite judges a baseline of no output, and that is not green
/// (ADR-058, D7; review run 3 of #13, finding 4).
#[test]
fn baseline_of_no_suite_is_never_green() {
    let mut tests = accepted(VALID).tests;
    tests.suites.clear();
    let got = baseline(&tests, Vec::new()).expect("judged");
    assert!(got.runs.is_empty());
    assert!(!got.green, "{got:?}");
}

/// A suite's minimum is at least 1 inside the verdict too: a `Tests`
/// built by hand with `min_passed = 0` does not make a suite with no case
/// or only skipped ones green (ADR-058, D7; review run 3 of #13, finding
/// 4).
#[test]
fn zero_minimum_counts_as_one() {
    let mut tests = tests_with_min(1);
    tests.suites[0].min_passed = 0;
    let skipped = [tc("src/a.test.ts", "skip", CaseOutcome::Skipped)];
    let one = passing(1);
    for (shape, cases, green) in [
        ("no case", &[][..], false),
        ("only skipped", &skipped[..], false),
        ("one pass", &one[..], true),
    ] {
        let got = baseline(
            &tests,
            vec![output("unit", ExitStatus::Code(0), Some(cases))],
        )
        .expect("judged");
        assert_eq!(got.green, green, "{shape}: {got:?}");
    }
}

#[test]
fn suite_min_passed_bounds() {
    for bad in ["0", "100001", "-1", "\"1\""] {
        refused_at(
            &valid_with("min_passed = 100", &format!("min_passed = {bad}")),
            "tests.suite[0].min_passed",
        );
    }
    assert_eq!(tests_with_min(1).suites[0].min_passed, 1);
    assert_eq!(tests_with_min(100_000).suites[0].min_passed, 100_000);
}

fn limits_run(field: &str, value: &str) -> String {
    let start = VALID.find("[limits.run]").expect("run");
    let end = VALID.find("[[service]]").expect("service");
    let section = &VALID[start..end];
    let line_start = section.find(&format!("\n{field} = ")).expect(field) + 1;
    let line_end = line_start + section[line_start..].find('\n').expect("eol");
    let new = format!(
        "{}{field} = {value}{}",
        &section[..line_start],
        &section[line_end..]
    );
    edit(VALID, section, &new)
}

#[test]
fn processes_need_n_plus_3() {
    // Two containers in Agent and Verify pods.
    refused_at(
        &limits_run("processes", "4"),
        "limits.run.processes: 4 is below 5",
    );
    assert_eq!(
        accepted(&limits_run("processes", "5")).run_limits.processes,
        5
    );
    // One container in the Prepare pod.
    let prepare = |n: u32| {
        valid_with(
            "processes = 1024\ncpu_millis = 4000\nworkspace_bytes = 4294967296",
            &format!("processes = {n}\ncpu_millis = 4000\nworkspace_bytes = 4294967296"),
        )
    };
    refused_at(&prepare(3), "limits.prepare.processes: 3 is below 4");
    assert_eq!(accepted(&prepare(4)).prepare_limits.processes, 4);
}

#[test]
fn pod_limits_checked_at_load() {
    // 1 GiB + 2 × (1 GiB + 64 MiB) = 3,355,443,200 bytes.
    assert_eq!(
        accepted(&limits_run("memory_bytes", "3355443200"))
            .run_limits
            .memory_bytes,
        3_355_443_200
    );
    let detail = refused_at(&limits_run("memory_bytes", "3355443199"), "limits.run");
    assert!(detail.contains("3355443200"), "{detail}");
    refused_at(&limits_run("cpu_millis", "9"), "limits.run");
}

#[test]
fn limits_refuse_zero_negative_overflow() {
    for (field, value) in [
        ("memory_bytes", "0"),
        ("memory_bytes", "-1"),
        ("memory_bytes", "-9223372036854775808"),
        ("workspace_inodes", "0"),
        ("processes", "4294967296"),
        ("cpu_millis", "-4000"),
        ("tmp_bytes", "\"1\""),
    ] {
        refused_at(&limits_run(field, value), &format!("limits.run.{field}"));
    }
    // Past i64::MAX is not TOML of the subset.
    refused_at(&limits_run("memory_bytes", "9223372036854775808"), "format");
    // Command limits have the same rules.
    refused_at(
        &valid_with("wall_ms = 1800000", "wall_ms = 0"),
        "prepare.step[0].wall_ms",
    );
    refused_at(
        &valid_with("wall_ms = 1800000", "wall_ms = 14400001"),
        "prepare.step[0].wall_ms",
    );
    accepted(&valid_with("wall_ms = 1800000", "wall_ms = 14400000"));
    refused_at(
        &valid_with("output_bytes = 16777216", "output_bytes = 268435457"),
        "prepare.step[0].output_bytes",
    );
    refused_at(
        &valid_with("egress_port = 3128", "egress_port = 65536"),
        "prepare.egress_port",
    );
    refused_at(
        &valid_with("failure_exit = 1", "failure_exit = 0"),
        "tests.failure_exit",
    );
    refused_at(
        &valid_with("failure_exit = 1", "failure_exit = 256"),
        "tests.failure_exit",
    );
}

fn seal_with(paths: &str, discover: Option<&str>) -> String {
    let to = match discover {
        Some(d) => format!("paths = {paths}\ndiscover = \"{d}\""),
        None => format!("paths = {paths}"),
    };
    valid_with("paths = []\ndiscover = \"node_modules\"", &to)
}

#[test]
fn seal_paths_must_not_overlap() {
    for paths in [
        "[\"node_modules\", \"node_modules/x\"]",
        "[\"a\", \"b\", \"a\"]",
        "[\"x/node_modules\", \"x\"]",
    ] {
        refused_at(&seal_with(paths, None), "prepare.seal.paths");
    }
    let c = accepted(&seal_with(
        "[\"node_modules\", \"node_modules-x\", \"x/node_modules\"]",
        None,
    ));
    assert_eq!(c.prepare.seal.paths.len(), 3);
    assert_eq!(c.prepare.seal.discover, None);
}

#[test]
fn seal_paths_are_canonical_relative() {
    for path in [
        "./node_modules",
        "node_modules/",
        "/workspace/node_modules",
        "a//b",
        "..",
        "a/../b",
        "",
    ] {
        refused_at(
            &seal_with(&format!("[\"{path}\"]"), None),
            "prepare.seal.paths[0]",
        );
    }
    for discover in ["a/b", "", ".", "..", "/node_modules"] {
        refused_at(&seal_with("[]", Some(discover)), "prepare.seal.discover");
    }
    refused_at(&seal_with("[]", None), "prepare.seal: nothing to seal");
}

#[test]
fn proxy_variables_are_runner_owned() {
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "Https_Proxy",
        "HTTP_PROXY",
        "http_proxy",
        "NO_PROXY",
        "no_proxy",
        "ALL_PROXY",
        "YARN_HTTPS_PROXY",
        "YARN_HTTP_PROXY",
        "npm_config_proxy",
        "npm_config_https_proxy",
        "NPM_CONFIG_NOPROXY",
    ] {
        let detail = refused_at(
            &valid_with("HOME = \"/tmp/home\"", &format!("{name} = \"http://x\"")),
            "prepare.step[0].environment",
        );
        assert!(detail.contains("runner sets"), "{name}: {detail}");
    }
    // Every environment table has the rule: setup, data, suites, services.
    refused_at(
        &valid_with("TZ = \"UTC\"", "https_proxy = \"x\""),
        "tests.suite[0].environment.https_proxy",
    );
    refused_at(
        &valid_with("PGUSER = \"postgres\"", "NO_PROXY = \"*\""),
        "data.environment.NO_PROXY",
    );
}

#[test]
fn environment_grammar() {
    for name in [
        "\"1A\"",
        "\"A-B\"",
        "\"\"",
        "\"\u{c4}\"",
        "\"A B\"",
        "\"A=B\"",
    ] {
        refused_at(
            &valid_with("HOME = \"/tmp/home\"", &format!("{name} = \"x\"")),
            "prepare.step[0].environment",
        );
    }
    refused_at(
        &valid_with("HOME = \"/tmp/home\"", "HOME = \"a\\u0000b\""),
        "prepare.step[0].environment.HOME: contains NUL",
    );
    refused_at(
        &valid_with("HOME = \"/tmp/home\"", "HOME = 1"),
        "prepare.step[0].environment.HOME: must be a string",
    );
    let c = accepted(&valid_with(
        "HOME = \"/tmp/home\"",
        "_a1 = \"\", B = \"x=y\"",
    ));
    let names: Vec<&str> = c.prepare.steps[0]
        .environment
        .0
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, ["_a1", "B"]);
    let many: Vec<String> = (0..65).map(|k| format!("V{k} = \"x\"")).collect();
    refused_at(
        &valid_with("HOME = \"/tmp/home\"", &many.join(", ")),
        "prepare.step[0].environment: 65 entries",
    );
}

#[test]
fn data_rules() {
    refused_at(
        &valid_with(
            "seed_database = \"app_seed\"",
            "seed_database = \"postgres\"",
        ),
        "data.seed_database",
    );
    for bad in ["App", "1db", "a-b", "", "a.b"] {
        refused_at(
            &valid_with(
                "seed_database = \"app_seed\"",
                &format!("seed_database = \"{bad}\""),
            ),
            "data.seed_database",
        );
    }
    refused_at(
        &valid_with(
            "seed_database = \"app_seed\"",
            &format!("seed_database = \"{}\"", "a".repeat(64)),
        ),
        "data.seed_database",
    );
    refused_at(
        &valid_with(
            "container = \"db\"\nenvironment = { PGUSER",
            "container = \"x\"\nenvironment = { PGUSER",
        ),
        "data.container",
    );
    let steps_at = VALID.find("[[data.step]]").expect("step");
    let no_steps = edit(
        VALID,
        &VALID[steps_at..VALID.find("[tests]").expect("t")],
        "",
    );
    refused_at(&no_steps, "data.step: missing");
}

#[test]
fn junit_and_container_placement() {
    for junit in [
        "/tmp",
        "/tmp/",
        "tmp/r.xml",
        "/var/r.xml",
        "/tmp/../r.xml",
        "/tmp//r.xml",
    ] {
        refused_at(
            &valid_with(
                "junit = \"/tmp/junit.xml\"",
                &format!("junit = \"{junit}\""),
            ),
            "tests.junit",
        );
    }
    // Prepare steps run in the first container, the only one of its pod.
    refused_at(
        &valid_with(
            "container = \"app\"\nrun = [\"/usr/local/bin/npm\"",
            "container = \"db\"\nrun = [\"/usr/local/bin/npm\"",
        ),
        "prepare.step[0].container",
    );
    refused_at(
        &valid_with(
            "container = \"app\"\nrun = [\"/bin/cp\"",
            "container = \"nope\"\nrun = [\"/bin/cp\"",
        ),
        "setup.step[0].container: no container",
    );
    refused_at(
        &valid_with("name = \"fixture\"", "name = \"Fixture\""),
        "name",
    );
    refused_at(
        &valid_with(
            "commit = \"0123456789abcdef0123456789abcdef01234567\"",
            "commit = \"0123456789ABCDEF0123456789abcdef01234567\"",
        ),
        "repository.commit",
    );
    refused_at(
        &valid_with(
            "url = \"https://example.com/acme/app\"",
            "url = \"http://example.com/acme/app\"",
        ),
        "repository.url",
    );
}

#[test]
fn config_size_and_depth_bounds() {
    let padding = "#".repeat(crate::config::MAX_CONFIG_BYTES - VALID.len() - 1);
    let at_bound = format!("{VALID}\n{padding}");
    assert_eq!(at_bound.len(), crate::config::MAX_CONFIG_BYTES);
    accepted(&at_bound);
    refused_at(&format!("{at_bound}#"), "format");
    // One level deeper than the format needs.
    refused_at(
        &valid_with(
            "environment = { TZ = \"UTC\",",
            "environment = { X = { Y = \"z\" }, TZ = \"UTC\",",
        ),
        "format",
    );
}

// ------------------------------------------- runner paths (ADR-065, D2)

fn runner_paths_of(text: &str) -> Vec<String> {
    accepted(text)
        .tests
        .runner_paths()
        .iter()
        .map(|p| String::from(p.as_str()))
        .collect()
}

/// `[tests] runner_paths` is required, may be empty, and holds canonical
/// relative paths by the `RelativePath` rule, each once; a look-alike of
/// a path is another path and is taken as written. Every refusal names
/// the key's path.
#[test]
fn runner_paths_loader_rules() {
    let declared = "runner_paths = [\"vitest.config.ts\"]\n";
    refused_at(&valid_with(declared, ""), "tests.runner_paths: missing");
    refused_at(
        &valid_with(declared, "runner_paths = \"vitest.config.ts\"\n"),
        "tests.runner_paths",
    );
    for (entries, at) in [
        ("\"a\", \"a\"", "tests.runner_paths[1]"),
        ("\"a\", \"b\", \"a\"", "tests.runner_paths[2]"),
        ("\"../a\"", "tests.runner_paths[0]"),
        ("\"a/../b\"", "tests.runner_paths[0]"),
        ("\"/workspace/a\"", "tests.runner_paths[0]"),
        ("\"\"", "tests.runner_paths[0]"),
        ("\" \"", "tests.runner_paths[0]"),
        ("\"a\\\\b\"", "tests.runner_paths[0]"),
        ("\"a/\"", "tests.runner_paths[0]"),
        ("\"./a\"", "tests.runner_paths[0]"),
        ("\"a//b\"", "tests.runner_paths[0]"),
        ("1", "tests.runner_paths[0]"),
    ] {
        let text = valid_with(declared, &format!("runner_paths = [{entries}]\n"));
        refused_at(&text, at);
    }
    // Empty is a list too: the operator says the runner loads nothing
    // of the workspace but what the commands name.
    assert_eq!(
        runner_paths_of(&valid_with(declared, "runner_paths = []\n")),
        ["node_modules/.bin/vitest"]
    );
    // Look-alikes are other paths: the runner loads the exact one.
    let alike = valid_with(
        declared,
        "runner_paths = [\"vіtest.config.ts\", \"Vitest.config.ts\", \"setup/vitest.ts \", \"~/x\", \"a\\u200b\"]\n",
    );
    assert_eq!(
        runner_paths_of(&alike),
        [
            "vіtest.config.ts",
            "Vitest.config.ts",
            "setup/vitest.ts ",
            "~/x",
            "a\u{200b}",
            "node_modules/.bin/vitest"
        ]
    );
}

/// The paths a suite command names are runner paths too: the program and
/// every whole literal argument under `/workspace/` with something after
/// the prefix that is a canonical relative path, the prefix removed, in
/// suite order (program, then arguments; baseline, then single), after
/// the declared ones and each once. `/workspace` alone, an option that
/// holds the path (`--x=/workspace/a`), a path that is not canonical and
/// a look-alike prefix are not: the operator lists such files.
#[test]
fn runner_paths_add_workspace_command_paths() {
    assert_eq!(
        runner_paths_of(VALID),
        ["vitest.config.ts", "node_modules/.bin/vitest"]
    );
    let text = valid_with(
        "baseline = [\"/workspace/node_modules/.bin/vitest\", \"run\",",
        "baseline = [\"/workspace/node_modules/.bin/vitest\", \"run\", \"/workspace/node_modules/vitest/vitest.mjs\", \"/workspace\", \"/workspace/\", \"--x=/workspace/a\", \"/workspace/a//b\", \"/workspace/./c\", \"/workspacex/d\", \"workspace/e\", \"/workspace/vitest.config.ts\", \"/workspace/setup/e2e.ts\",",
    );
    let text = edit(
        &text,
        "single = [\"/workspace/node_modules/.bin/vitest\", \"run\",",
        "single = [\"/usr/local/bin/node\", \"/workspace/node_modules/vitest/vitest.mjs\", \"/workspace/single.setup.ts\", \"run\",",
    );
    assert_eq!(
        runner_paths_of(&text),
        [
            "vitest.config.ts",
            "node_modules/.bin/vitest",
            "node_modules/vitest/vitest.mjs",
            "setup/e2e.ts",
            "single.setup.ts",
        ]
    );
    // A later suite's paths come after an earlier one's.
    let two = valid_with(
        "[[tests.suite]]",
        &format!(
            "{}[[tests.suite]]",
            TIMEZONE_SUITE.replace(
                "\"/workspace/node_modules/.bin/vitest\", \"run\", \"--reporter=junit\"",
                "\"/workspace/node_modules/.bin/vitest\", \"run\", \"/workspace/tz.setup.ts\", \"--reporter=junit\""
            )
        ),
    );
    assert_eq!(
        runner_paths_of(&two),
        [
            "vitest.config.ts",
            "node_modules/.bin/vitest",
            "tz.setup.ts"
        ]
    );
}

// ------------------------------------------------------ artifacts (ADR-070)

/// The SHA-256 pins of the two Documenso assets ADR-070 measured.
const PIN_AMD64: &str = "7c499a27924ce92ff3f695a18657fc99a31538cf6edff788ed51666e3fcdb38e";
const PIN_ARM64: &str = "89d25afaef3809cd128c171948eb3db199401d5f35c85f1e48ecdd3f99660aeb";

/// One `[[prepare.artifact]]` named `name` at `destination`, with both
/// sources inline and `extra` lines after them.
fn artifact_entry(name: &str, destination: &str, extra: &str) -> String {
    format!(
        "[[prepare.artifact]]\nname = \"{name}\"\ndestination = \"{destination}\"\n\
         amd64 = {{ url = \"https://example.com/a/{name}-x64.gz\", sha256 = \"{PIN_AMD64}\", bytes = 1000 }}\n\
         arm64 = {{ url = \"https://example.com/a/{name}-arm64.gz\", sha256 = \"{PIN_ARM64}\", bytes = 1000 }}\n\
         {extra}\n"
    )
}

/// [`VALID`] with `entries` before `[prepare.seal]`.
fn with_artifacts(entries: &str) -> String {
    valid_with("[prepare.seal]", &format!("{entries}\n[prepare.seal]"))
}

fn one_artifact() -> String {
    with_artifacts(&artifact_entry("skia", "/tmp/a.gz", ""))
}

/// Without the key a configuration loads as before, with no artifact;
/// so does the shipped Cal.diy, which declares none. The shipped
/// Documenso declares the skia-canvas asset of each platform (ADR-070).
#[test]
fn artifact_key_absent_loads_as_before() {
    assert!(accepted(VALID).prepare.artifacts.is_empty());
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas");
    let shipped =
        |name: &str| accepted(&std::fs::read_to_string(dir.join(name)).expect("a shipped replica"));
    assert!(shipped("cal-diy.toml").prepare.artifacts.is_empty());
    let documenso = shipped("documenso.toml");
    let [skia] = documenso.prepare.artifacts.as_slice() else {
        panic!("{:?}", documenso.prepare.artifacts);
    };
    assert_eq!(skia.name, "skia-canvas");
    assert_eq!(skia.destination, "/tmp/boneli-artifacts/skia-canvas.gz");
    assert_eq!(
        skia.redirect_hosts,
        ["release-assets.githubusercontent.com"]
    );
    let release = "https://github.com/documenso/skia-canvas/releases/download/v3.0.8-documenso.3";
    for (arch, asset, sha256, bytes) in [
        (
            Arch::Amd64,
            "linux-x64-glibc.gz",
            "7c499a27924ce92ff3f695a18657fc99a31538cf6edff788ed51666e3fcdb38e",
            12_395_685,
        ),
        (
            Arch::Arm64,
            "linux-arm64-glibc.gz",
            "89d25afaef3809cd128c171948eb3db199401d5f35c85f1e48ecdd3f99660aeb",
            12_479_848,
        ),
    ] {
        let s = skia.source_on(arch).expect("a source on both platforms");
        assert_eq!(s.url.to_string(), format!("{release}/{asset}"));
        let hex: String = s.sha256.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, sha256);
        assert_eq!(s.bytes, bytes);
    }
    let c = accepted(&one_artifact());
    assert_eq!(c.prepare.artifacts.len(), 1);
    let a = &c.prepare.artifacts[0];
    assert_eq!(a.name, "skia");
    assert_eq!(a.destination, "/tmp/a.gz");
    assert!(a.redirect_hosts.is_empty());
    let amd64 = a.source_on(Arch::Amd64).expect("amd64");
    assert_eq!(amd64.url.to_string(), "https://example.com/a/skia-x64.gz");
    assert_eq!(amd64.bytes, 1000);
    assert_eq!(amd64.sha256[0], 0x7c);
    assert_eq!(amd64.sha256[31], 0x8e);
    assert_eq!(a.source_on(Arch::Arm64).expect("arm64").sha256[0], 0x89);
}

/// 1 to 8 entries: an empty array and a ninth entry are refused.
#[test]
fn artifact_count_bounds() {
    let empty = valid_with(
        "egress_port = 3128\n",
        "egress_port = 3128\nartifact = []\n",
    );
    let detail = refused_at(&empty, "prepare.artifact");
    assert!(detail.contains("0 entries"), "{detail}");
    let many = |n: usize| {
        with_artifacts(
            &(0..n)
                .map(|k| artifact_entry(&format!("a{k}"), &format!("/tmp/a{k}"), ""))
                .collect::<String>(),
        )
    };
    assert_eq!(accepted(&many(1)).prepare.artifacts.len(), 1);
    assert_eq!(accepted(&many(8)).prepare.artifacts.len(), 8);
    let detail = refused_at(&many(9), "prepare.artifact");
    assert!(detail.contains("9 entries"), "{detail}");
}

/// Every key of an entry and of a source is listed, and every required
/// one is there; the refusal names the key.
#[test]
fn artifact_keys_are_exact() {
    refused_at(
        &with_artifacts(&artifact_entry("a", "/tmp/a", "mode = \"0755\"")),
        "prepare.artifact[0].mode",
    );
    let text = one_artifact().replacen(
        "bytes = 1000 }",
        &format!("bytes = 1000, sha512 = \"{PIN_AMD64}\" }}"),
        1,
    );
    refused_at(&text, "prepare.artifact[0].amd64.sha512");
    let entry = artifact_entry("a", "/tmp/a", "");
    for (from, to, at) in [
        ("name = \"a\"\n", "", "prepare.artifact[0].name"),
        (
            "destination = \"/tmp/a\"\n",
            "",
            "prepare.artifact[0].destination",
        ),
        (
            "url = \"https://example.com/a/a-x64.gz\", ",
            "",
            "prepare.artifact[0].amd64.url",
        ),
        (
            &format!("sha256 = \"{PIN_AMD64}\", "),
            "",
            "prepare.artifact[0].amd64.sha256",
        ),
        (", bytes = 1000 }", " }", "prepare.artifact[0].amd64.bytes"),
    ] {
        let text = with_artifacts(&edit(&entry, from, to));
        let detail = refused_at(&text, at);
        assert!(detail.ends_with("missing"), "{detail}");
    }
}

/// An entry with neither architecture is refused; one with a single
/// architecture loads and has no source on the other.
#[test]
fn artifact_needs_a_source() {
    let entry = artifact_entry("a", "/tmp/a", "");
    let amd64 = entry
        .lines()
        .find(|l| l.starts_with("amd64"))
        .expect("amd64");
    let arm64 = entry
        .lines()
        .find(|l| l.starts_with("arm64"))
        .expect("arm64");
    let neither = edit(&edit(&entry, amd64, ""), arm64, "");
    let detail = refused_at(&with_artifacts(&neither), "prepare.artifact[0]");
    assert!(detail.contains("no source"), "{detail}");
    let only_amd64 = accepted(&with_artifacts(&edit(&entry, arm64, "")));
    let a = &only_amd64.prepare.artifacts[0];
    assert!(a.source_on(Arch::Amd64).is_some());
    assert!(a.source_on(Arch::Arm64).is_none());
    let only_arm64 = accepted(&with_artifacts(&edit(&entry, amd64, "")));
    assert!(
        only_arm64.prepare.artifacts[0]
            .source_on(Arch::Amd64)
            .is_none()
    );
}

/// Names are unique, and no two destinations are equal or one beneath
/// the other.
#[test]
fn artifact_names_and_destinations_unique() {
    let names = artifact_entry("a", "/tmp/a", "") + &artifact_entry("a", "/tmp/b", "");
    let detail = refused_at(&with_artifacts(&names), "prepare.artifact");
    assert!(detail.contains("two artifacts are named"), "{detail}");
    for (one, two) in [
        ("/tmp/a", "/tmp/a"),
        ("/tmp/a", "/tmp/a/b"),
        ("/tmp/a/b", "/tmp/a"),
    ] {
        let both = artifact_entry("a", one, "") + &artifact_entry("b", two, "");
        let detail = refused_at(&with_artifacts(&both), "prepare.artifact");
        assert!(detail.contains("equal or one"), "{one} {two}: {detail}");
    }
    let apart = artifact_entry("a", "/tmp/a/b", "") + &artifact_entry("b", "/tmp/a/c", "");
    accepted(&with_artifacts(&apart));
    let near = artifact_entry("a", "/tmp/a", "") + &artifact_entry("b", "/tmp/ab", "");
    accepted(&with_artifacts(&near));
}

/// A destination is `/tmp/` and a canonical relative path in visible
/// ASCII, at most 4,096 bytes; `~` is a literal name.
#[test]
fn artifact_destination_forms() {
    let at = |dest: &str| with_artifacts(&artifact_entry("a", dest, ""));
    for dest in ["/tmp/a.gz", "/tmp/~/x", "/tmp/a-b_c.d/e+f"] {
        assert_eq!(accepted(&at(dest)).prepare.artifacts[0].destination, dest);
    }
    let longest = format!("/tmp/{}", "a/".repeat(2_045) + "b");
    assert_eq!(longest.len(), 4_096);
    accepted(&at(&longest));
    let over = format!("{longest}c");
    for dest in [
        "/tmp",
        "/tmp/",
        "/tmpx/a",
        "/var/tmp/a",
        "tmp/a",
        "~/x",
        "file:/tmp/x",
        "/tmp/./a",
        "/tmp/../etc/x",
        "/tmp//a",
        "/tmp/a/",
        over.as_str(),
        "/tmp/a b",
        "/tmp/a\\tb",
        "/tmp/a\\u00A0",
        "/tmp/a\\u200B",
        "/tmp/a\\uFF0Fb",
        "/tmp/a\\u2215b",
        "/tmp/a\\\\b",
    ] {
        refused_at(&at(dest), "prepare.artifact[0].destination");
    }
    // NUL never reaches the rule: the TOML subset refuses the escape, or
    // the rule does.
    assert!(matches!(
        load_str(&at("/tmp/a\\u0000")),
        Err(ReplicaError::Config { .. })
    ));
}

/// A URL is the canonical `https` form of `ArtifactUrl`; GitHub's hosts
/// are allowed here, while `[prepare] egress` still refuses them.
#[test]
fn artifact_url_forms() {
    let github = "https://github.com/o/r/releases/download/v1/a.gz";
    let with_url = |url: &str| one_artifact().replacen("https://example.com/a/skia-x64.gz", url, 1);
    let c = accepted(&with_url(github));
    assert_eq!(
        c.prepare.artifacts[0]
            .source_on(Arch::Amd64)
            .expect("amd64")
            .url
            .to_string(),
        github
    );
    refused_at(
        &valid_with(
            "egress = [\"registry.npmjs.org:443\"]",
            "egress = [\"github.com:443\"]",
        ),
        "prepare.egress[0]",
    );
    let long = format!("https://example.com/{}", "a".repeat(2_049 - 20));
    assert_eq!(long.len(), 2_049);
    for url in [
        "https://GitHub.com/o/r/a.gz",
        "http://example.com/a.gz",
        "HTTPS://example.com/a.gz",
        "https://example.com/a.gz?x=1",
        "https://example.com/a.gz#f",
        "https://example.com/a%20b.gz",
        "https://user@example.com/a.gz",
        "https://example.com:443/a.gz",
        "https://example.com:8443/a.gz",
        "https://1.2.3.4/a.gz",
        "https://[::1]/a.gz",
        "https://example.com./a.gz",
        "https://example.com/a//b.gz",
        "https://example.com/a/../b.gz",
        long.as_str(),
    ] {
        let detail = refused_at(&with_url(url), "prepare.artifact[0].amd64.url");
        assert!(detail.contains("the artifact URL"), "{url}: {detail}");
    }
}

/// `sha256` is exactly 64 lowercase hex digits; `bytes` is 1 to
/// 268,435,456.
#[test]
fn artifact_pin_forms() {
    let with_pin = |pin: &str| one_artifact().replacen(PIN_AMD64, pin, 1);
    let upper = PIN_AMD64.to_uppercase();
    let short = &PIN_AMD64[..63];
    let long = format!("{PIN_AMD64}0");
    let prefixed = format!("sha256:{PIN_AMD64}");
    let g = format!("g{}", &PIN_AMD64[1..]);
    for pin in [upper.as_str(), short, &long, &prefixed, &g] {
        refused_at(&with_pin(pin), "prepare.artifact[0].amd64.sha256");
    }
    let with_bytes = |bytes: &str| {
        // One artifact on amd64 only, so the per-architecture sum is the
        // entry's own.
        let entry = artifact_entry("a", "/tmp/a", "");
        let arm64 = entry
            .lines()
            .find(|l| l.starts_with("arm64"))
            .expect("arm64");
        with_artifacts(&edit(
            &edit(&entry, arm64, ""),
            "bytes = 1000",
            &format!("bytes = {bytes}"),
        ))
    };
    for bytes in ["0", "268435457", "-1", "\"1000\"", "1.5"] {
        assert!(
            matches!(
                load_str(&with_bytes(bytes)),
                Err(ReplicaError::Config { .. })
            ),
            "{bytes}"
        );
    }
    for bytes in ["0", "268435457", "-1", "\"1000\""] {
        refused_at(&with_bytes(bytes), "prepare.artifact[0].amd64.bytes");
    }
    for (bytes, n) in [("1", 1), ("268435456", 268_435_456)] {
        let c = accepted(&with_bytes(bytes));
        assert_eq!(
            c.prepare.artifacts[0]
                .source_on(Arch::Amd64)
                .expect("amd64")
                .bytes,
            n
        );
    }
}

/// Per architecture the pinned lengths together are at most
/// 268,435,456; an entry on one architecture counts only there.
#[test]
fn artifact_sum_per_arch() {
    let half = |name: &str, a: u64, b: u64| {
        artifact_entry(name, &format!("/tmp/{name}"), "")
            .replacen("bytes = 1000", &format!("bytes = {a}"), 1)
            .replacen("bytes = 1000", &format!("bytes = {b}"), 1)
    };
    let fits = half("a", 134_217_728, 1) + &half("b", 134_217_728, 1);
    accepted(&with_artifacts(&fits));
    let over = half("a", 134_217_728, 1) + &half("b", 134_217_729, 1);
    let detail = refused_at(&with_artifacts(&over), "prepare.artifact");
    assert!(
        detail.contains("amd64 artifacts hold 268435457 bytes"),
        "{detail}"
    );
    let over_arm = half("a", 1, 134_217_728) + &half("b", 1, 134_217_729);
    let detail = refused_at(&with_artifacts(&over_arm), "prepare.artifact");
    assert!(
        detail.contains("arm64 artifacts hold 268435457 bytes"),
        "{detail}"
    );
    // An amd64-only entry does not count on arm64, nor the other way.
    let entry = half("b", 134_217_729, 1);
    let arm64 = entry
        .lines()
        .find(|l| l.starts_with("arm64"))
        .expect("arm64");
    let amd64_only = edit(&entry, arm64, "");
    let mixed = half("a", 1, 134_217_728) + &amd64_only;
    let c = accepted(&with_artifacts(&mixed));
    assert!(c.prepare.artifacts[1].source_on(Arch::Arm64).is_none());
}

/// The pinned lengths of an architecture fit the Prepare pod's `/tmp`,
/// where the destinations are, on any page size up to 64 KiB: each length
/// is charged in whole pages of 65,536 B, and the charges together are at
/// most `tmp_bytes`.
#[test]
fn artifact_fits_prepare_tmp() {
    let text = |tmp: u64, sizes: &[u64]| {
        let entries: String = sizes
            .iter()
            .enumerate()
            .map(|(n, bytes)| {
                artifact_entry(&format!("a{n}"), &format!("/tmp/a{n}"), "")
                    .replace("bytes = 1000", &format!("bytes = {bytes}"))
            })
            .collect();
        edit(
            &with_artifacts(&entries),
            "tmp_bytes = 2147483648",
            &format!("tmp_bytes = {tmp}"),
        )
    };
    accepted(&text(65_536, &[65_536]));
    let detail = refused_at(&text(65_536, &[65_537]), "prepare.artifact");
    assert!(
        detail.contains("limits.prepare.tmp_bytes 65536"),
        "{detail}"
    );
    assert!(
        detail.contains("amd64 artifacts take 131072 bytes in whole pages of 65536 bytes"),
        "{detail}"
    );
    // The review's set: 5,000 bytes in all at `tmp_bytes` 5,000, which a
    // 4 KiB-page tmpfs of 2 pages cannot hold.
    let detail = refused_at(&text(5_000, &[1_667, 1_667, 1_666]), "prepare.artifact");
    assert!(detail.contains("take 196608 bytes"), "{detail}");
    // Two pages of 4 KiB fit 16 of them, but not two of 64 KiB.
    let detail = refused_at(&text(65_536, &[4_096, 4_096]), "prepare.artifact");
    assert!(detail.contains("take 131072 bytes"), "{detail}");
    // Charges that end exactly on `tmp_bytes` fit; one byte less does not.
    accepted(&text(131_072, &[65_536, 1]));
    refused_at(&text(131_071, &[65_536, 1]), "prepare.artifact");
}

/// A configuration with artifacts needs one Prepare task more than the
/// loader's minimum for one container: an append holds the anchor, the
/// exec's first stage until it is reaped, and `sh`, `printf`'s subshell
/// and `base64` at once (ADR-070, D5). Without artifacts the minimum
/// stays containers + 3.
#[test]
fn artifacts_need_the_append_peak_in_processes() {
    let prepare = |text: &str, n: u32| {
        edit(
            text,
            "processes = 1024\ncpu_millis = 4000\nworkspace_bytes = 4294967296",
            &format!("processes = {n}\ncpu_millis = 4000\nworkspace_bytes = 4294967296"),
        )
    };
    let detail = refused_at(&prepare(&one_artifact(), 4), "limits.prepare.processes");
    assert!(
        detail.starts_with("limits.prepare.processes: 4 is below 5:"),
        "{detail}"
    );
    assert!(detail.contains("ADR-070, D5"), "{detail}");
    let c = accepted(&prepare(&one_artifact(), 5));
    assert_eq!(c.prepare_limits.processes, 5);
    assert_eq!(c.prepare.artifacts.len(), 1);
    assert_eq!(accepted(&prepare(VALID, 4)).prepare_limits.processes, 4);
}

/// `redirect_hosts` holds 1 to 4 host names without a port or an
/// address, canonical and unique; upper case is folded.
#[test]
fn redirect_host_forms() {
    let with_hosts = |hosts: &str| {
        with_artifacts(&artifact_entry(
            "a",
            "/tmp/a",
            &format!("redirect_hosts = {hosts}"),
        ))
    };
    let c = accepted(&with_hosts(
        "[\"release-assets.githubusercontent.com\", \"Mirror.Example\"]",
    ));
    assert_eq!(
        c.prepare.artifacts[0].redirect_hosts,
        ["release-assets.githubusercontent.com", "mirror.example"]
    );
    accepted(&with_hosts(
        "[\"a.example\", \"b.example\", \"c.example\", \"d.example\"]",
    ));
    for (hosts, at) in [
        ("[]", "prepare.artifact[0].redirect_hosts"),
        (
            "[\"a.example\", \"b.example\", \"c.example\", \"d.example\", \"e.example\"]",
            "prepare.artifact[0].redirect_hosts",
        ),
        (
            "[\"a.example:443\"]",
            "prepare.artifact[0].redirect_hosts[0]",
        ),
        ("[\"1.2.3.4\"]", "prepare.artifact[0].redirect_hosts[0]"),
        ("[\"[::1]\"]", "prepare.artifact[0].redirect_hosts[0]"),
        (
            "[\"*.githubusercontent.com\"]",
            "prepare.artifact[0].redirect_hosts[0]",
        ),
        ("[\"a example\"]", "prepare.artifact[0].redirect_hosts[0]"),
        (
            "[\"A.example\", \"a.example\"]",
            "prepare.artifact[0].redirect_hosts[1]",
        ),
        ("\"a.example\"", "prepare.artifact[0].redirect_hosts"),
    ] {
        refused_at(&with_hosts(hosts), at);
    }
}

/// An agent's configuration with the key is refused for the key alone,
/// before any entry is read: valid entries, malformed ones and an empty
/// array give the same refusal. The same bytes load as the operator's.
#[test]
fn agent_artifact_refused_before_its_entries() {
    let policy = valid_policy();
    let valid = one_artifact();
    let malformed = with_artifacts("[[prepare.artifact]]\nname = \"A B\"\nsha512 = 1\n");
    let empty = valid_with(
        "egress_port = 3128\n",
        "egress_port = 3128\nartifact = []\n",
    );
    let mut details = Vec::new();
    for text in [&valid, &malformed, &empty] {
        match load(&agent(text), &policy) {
            Err(ReplicaError::Config { detail }) => details.push(detail),
            other => panic!("expected Config, got {other:?}"),
        }
    }
    assert!(
        details[0].starts_with("prepare.artifact: "),
        "{}",
        details[0]
    );
    assert!(details[0].contains("agent"), "{}", details[0]);
    assert!(details.iter().all(|d| *d == details[0]), "{details:?}");
    for f in [crate::check, |c: &ReplicaConfig, p: &LoadPolicy| {
        crate::egress(c, p).map(|_| ())
    }] {
        assert!(matches!(
            f(&agent(&valid), &policy),
            Err(ReplicaError::Config { .. })
        ));
    }
    assert!(load(&agent(&agent_valid()), &policy).is_ok());
    assert!(load(&operator(&valid), &policy).is_ok());
}

/// A source as an inline table and as a sub-table of the entry load to
/// the same configuration: the TOML depth stays within 5.
#[test]
fn artifact_table_forms_agree() {
    let inline = with_artifacts(&artifact_entry(
        "a",
        "/tmp/a",
        "redirect_hosts = [\"release-assets.githubusercontent.com\"]",
    ));
    let sub = with_artifacts(&format!(
        "[[prepare.artifact]]\nname = \"a\"\ndestination = \"/tmp/a\"\n\
         redirect_hosts = [\"release-assets.githubusercontent.com\"]\n\n\
         [prepare.artifact.amd64]\nurl = \"https://example.com/a/a-x64.gz\"\n\
         sha256 = \"{PIN_AMD64}\"\nbytes = 1000\n\n\
         [prepare.artifact.arm64]\nurl = \"https://example.com/a/a-arm64.gz\"\n\
         sha256 = \"{PIN_ARM64}\"\nbytes = 1000\n"
    ));
    assert_eq!(accepted(&inline), accepted(&sub));
}

/// The shipped `replicas/cal-diy.toml`, loaded as the operator's (#250).
fn cal_diy() -> Config {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/cal-diy.toml");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    load(
        &ReplicaConfig {
            bytes,
            origin: ImageOrigin::Operator,
        },
        &LoadPolicy::default(),
    )
    .expect("the shipped cal-diy.toml loads")
}

/// The one file Cal.diy's `unit` baseline keeps out (ADR-071, D1).
const RESCHEDULE: &str = "packages/features/bookings/lib/handleNewBooking/test/reschedule.test.ts";

/// `n` passed cases of `file`.
fn passed_in(file: &str, n: u64) -> Vec<TestCase> {
    (0..n)
        .map(|k| tc(file, &format!("case {k}"), CaseOutcome::Passed))
        .collect()
}

/// Cal.diy's exclusions are exactly `--exclude <the reschedule file>` on
/// both architectures and only in `unit` (ADR-071, D1): no other glob, no
/// look-alike of the path (another script, a blank, a `./` or
/// `/workspace/` prefix keep nothing out), and no other runner flag, in
/// particular none that changes what an unhandled error does to the exit
/// status (ADR-058, D5). A single test still gets none.
#[test]
fn cal_diy_excludes_only_the_reschedule_file() {
    let config = cal_diy();
    let names: Vec<&str> = config
        .tests
        .suites
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, ["timezone", "integration", "unit"]);
    for arch in Arch::ALL {
        let k = usize::from(arch == Arch::Arm64);
        for suite in &config.tests.suites {
            let literals: Vec<Option<String>> =
                suite.exclude[k].iter().map(|t| t.literal()).collect();
            if suite.name == "unit" {
                assert_eq!(
                    literals,
                    [
                        Some(String::from("--exclude")),
                        Some(String::from(RESCHEDULE))
                    ],
                    "{arch:?}"
                );
                let argv = suite.baseline_on(arch);
                let n = argv.args.len();
                assert_eq!(
                    argv.args[n - 2..]
                        .iter()
                        .map(|t| t.literal())
                        .collect::<Vec<_>>(),
                    literals,
                    "{arch:?}: the exclusion goes last"
                );
            } else {
                assert!(literals.is_empty(), "{arch:?} {}: {literals:?}", suite.name);
            }
            assert!(
                !suite
                    .single
                    .args
                    .iter()
                    .any(|a| a.literal().is_some_and(|l| l.contains("--exclude"))),
                "{}",
                suite.name
            );
        }
    }
}

/// An unhandled rejection elsewhere in a suite still fails the run as
/// `NoReport` (run 48038292553's shape: exit 1, every case passed), in
/// each of the three suites, with the exclusion in force, and when the
/// excluded file ran anyway and its cases are in the report (ADR-071, D3).
#[test]
fn cal_diy_rejection_elsewhere_is_no_report() {
    let tests = cal_diy().tests;
    let at_min = |s: &crate::config::Suite| passed_in("packages/lib/a.test.ts", s.min_passed);
    for (k, rejected) in tests.suites.iter().enumerate() {
        for with_reschedule in [false, true] {
            let mut cases = passed_in("packages/lib/other.test.ts", rejected.min_passed + 42);
            if with_reschedule {
                cases.extend(passed_in(RESCHEDULE, 18));
            }
            let outputs = tests
                .suites
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    if i == k {
                        output(&s.name, ExitStatus::Code(tests.failure_exit), Some(&cases))
                    } else {
                        output(&s.name, ExitStatus::Code(0), Some(&at_min(s)))
                    }
                })
                .collect();
            let got = baseline(&tests, outputs);
            assert!(
                matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
                "{} (reschedule cases {with_reschedule}): {got:?}",
                rejected.name
            );
        }
    }
    // The positive control: every suite exits 0 at its minimum.
    let outputs = tests
        .suites
        .iter()
        .map(|s| output(&s.name, ExitStatus::Code(0), Some(&at_min(s))))
        .collect();
    assert!(baseline(&tests, outputs).expect("judged").green);
}

/// Each suite's `min_passed` is 99 % of the passed cases measured with the
/// exclusion, rounded down (ADR-071, D4), and inclusive: at the bound the
/// run is green, one passed case fewer in any one suite is not.
#[test]
fn cal_diy_min_passed_is_99_percent_of_measured() {
    const MEASURED: [(&str, u64); 3] = [("timezone", 62), ("integration", 114), ("unit", 4_128)];
    let tests = cal_diy().tests;
    let mins: Vec<u64> = tests.suites.iter().map(|s| s.min_passed).collect();
    assert_eq!(mins, [61, 112, 4_086]);
    for ((name, measured), suite) in MEASURED.iter().zip(&tests.suites) {
        assert_eq!(suite.name, *name);
        assert_eq!(suite.min_passed, measured * 99 / 100, "{name}");
    }
    let run = |short: Option<usize>| {
        let outputs = tests
            .suites
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let n = s.min_passed - u64::from(short == Some(i));
                output(
                    &s.name,
                    ExitStatus::Code(0),
                    Some(&passed_in("packages/lib/a.test.ts", n)),
                )
            })
            .collect();
        baseline(&tests, outputs).expect("judged").green
    };
    assert!(run(None));
    for (i, suite) in tests.suites.iter().enumerate() {
        assert!(!run(Some(i)), "{} one below", suite.name);
    }
}

// ------------------------------------------- agent rules (ADR-072, D2)

/// The catalogue is compared byte for byte, image and digest together: a
/// registry prefix, a look-alike letter, a trailing blank, the right
/// digest under another name and the right name at another digest are
/// all `Config` at the container. Look-alikes and blanks fail the
/// format's own rule first, at the same container.
#[test]
fn agent_rules_image_exact_bytes() {
    let policy = valid_policy();
    let base = agent_valid();
    assert!(load(&agent(&base), &policy).is_ok());
    for (from, to) in [
        (
            "image = \"library/node\"",
            "image = \"docker.io/library/node\"",
        ),
        ("image = \"library/node\"", "image = \"library/n\u{43e}de\""),
        ("image = \"library/node\"", "image = \"library/node \""),
        ("image = \"library/node\"", "image = \"library/nodejs\""),
        ("image = \"library/postgres\"", "image = \"library/node\""),
    ] {
        let text = edit(&base, from, to);
        let at = if to.contains("postgres") || from.contains("postgres") {
            "container[1]"
        } else {
            "container[0]"
        };
        agent_refused_at(&text, &policy, at);
        // The operator's own file is held to the format alone.
        if !to.contains('\u{43e}') && !to.contains("node \"") {
            assert!(load(&operator(&text), &policy).is_ok(), "{to}");
        }
    }
    let other_digest = edit(&base, NODE, &format!("sha256:{}", "3".repeat(64)));
    let detail = agent_refused_at(&other_digest, &policy, "container[0]");
    assert!(detail.contains("catalogue"), "{detail}");
    // A catalogue entry with the registry prefix does not admit the name
    // without it.
    let prefixed = LoadPolicy::new(
        &["registry.npmjs.org:443"],
        &[
            catalogue("docker.io/library/node", NODE),
            valid_images()[1].clone(),
        ],
        valid_max_pod(),
        valid_max_command(),
    )
    .expect("a policy");
    agent_refused_at(&base, &prefixed, "container[0]");
    // The catalogue itself follows the format's rules.
    for bad in [
        catalogue("library/n\u{43e}de", NODE),
        catalogue("library/node ", NODE),
        catalogue("library/node:22", NODE),
        catalogue("library/node", "sha256:abc"),
        catalogue("library/node", &NODE.to_uppercase()),
    ] {
        let got = LoadPolicy::new(
            &[],
            std::slice::from_ref(&bad),
            valid_max_pod(),
            valid_max_command(),
        );
        assert!(
            matches!(&got, Err(ReplicaError::Config { detail }) if detail.starts_with("policy.images[0].")),
            "{bad:?}: {got:?}"
        );
    }
}

/// The default policy is empty and zero: every agent configuration is
/// `Config`, one without egress too, while the operator's loads.
#[test]
fn agent_rules_default_policy_refuses() {
    let none = LoadPolicy::default();
    assert!(none.images().is_empty() && none.agent_egress().is_empty());
    let offline = edit(
        &agent_valid(),
        "egress = [\"registry.npmjs.org:443\"]",
        "egress = []",
    );
    for text in [agent_valid(), offline.clone()] {
        assert!(
            matches!(load(&agent(&text), &none), Err(ReplicaError::Config { .. })),
            "{text}"
        );
        assert!(load(&operator(&text), &none).is_ok());
    }
    agent_refused_at(&offline, &none, "container[0]");
}

/// Any exclusion key in an agent's configuration is `Config` naming it,
/// on either architecture or both (ADR-072, D2; ADR-058 D5).
#[test]
fn agent_rules_no_exclusions() {
    let policy = valid_policy();
    let arm = EXCLUSION;
    let amd = "exclude_amd64 = [\"--exclude\", \"src/flaky.test.ts\"]\n\
               excluded_files_amd64 = [\"src/flaky.test.ts\"]\n";
    for (text, at) in [
        (String::from(VALID), "tests.suite[0].exclude_arm64"),
        (valid_with(arm, amd), "tests.suite[0].exclude_amd64"),
        (
            valid_with(arm, &format!("{amd}{arm}")),
            "tests.suite[0].exclude_amd64",
        ),
    ] {
        let detail = agent_refused_at(&text, &policy, at);
        assert!(detail.contains("agent"), "{detail}");
        assert!(load(&operator(&text), &policy).is_ok());
    }
}

/// Every limit at its maximum passes; one unit over any pod field, a
/// command's wall time or an output bound is `Config` at its key.
#[test]
fn agent_rules_limits_inclusive() {
    let policy = valid_policy();
    let base = agent_valid();
    assert!(load(&agent(&base), &policy).is_ok(), "at every maximum");
    let max = valid_max_pod();
    let fields = [
        ("memory_bytes", max.memory_bytes),
        ("processes", u64::from(max.processes)),
        ("cpu_millis", u64::from(max.cpu_millis)),
        ("workspace_bytes", max.workspace_bytes),
        ("workspace_inodes", max.workspace_inodes),
        ("tmp_bytes", max.tmp_bytes),
        ("shm_bytes", max.shm_bytes),
    ];
    for (pod, table) in [("prepare", "[limits.prepare]"), ("run", "[limits.run]")] {
        for (key, value) in fields {
            // The key's line in the table, raised to one over the maximum.
            let start = base.find(table).expect("the table");
            let line_at = start + base[start..].find(&format!("\n{key} = ")).expect("the key") + 1;
            let end = line_at + base[line_at..].find('\n').expect("a line end");
            let text = format!("{}{key} = {}{}", &base[..line_at], value + 1, &base[end..]);
            agent_refused_at(&text, &policy, &format!("limits.{pod}.{key}"));
            assert!(load(&operator(&text), &policy).is_ok(), "{pod}.{key}");
        }
    }
    let wall = valid_max_command().wall_ms + 1;
    let output = valid_max_command().output_bytes + 1;
    for (from, to, at) in [
        (
            "wall_ms = 1800000".to_owned(),
            format!("wall_ms = {wall}"),
            "prepare.step[0].wall_ms",
        ),
        (
            "wall_ms = 60000\noutput_bytes = 65536".to_owned(),
            format!("wall_ms = {wall}\noutput_bytes = 65536"),
            "setup.step[0].wall_ms",
        ),
        (
            "wall_ms = 600000\noutput_bytes = 8388608\nenvironment = { DATABASE_URL".to_owned(),
            format!("wall_ms = {wall}\noutput_bytes = 8388608\nenvironment = {{ DATABASE_URL"),
            "data.step[0].wall_ms",
        ),
        (
            "health_ms = 60000".to_owned(),
            format!("health_ms = {wall}"),
            "service[0].health_ms",
        ),
        (
            "wall_ms = 2400000".to_owned(),
            format!("wall_ms = {wall}"),
            "tests.suite[0].wall_ms",
        ),
        (
            "output_bytes = 16777216".to_owned(),
            format!("output_bytes = {output}"),
            "prepare.step[0].output_bytes",
        ),
        (
            "wall_ms = 2400000\noutput_bytes = 8388608".to_owned(),
            format!("wall_ms = 2400000\noutput_bytes = {output}"),
            "tests.suite[0].output_bytes",
        ),
        (
            "report_bytes = 33554432".to_owned(),
            format!("report_bytes = {output}"),
            "tests.report_bytes",
        ),
    ] {
        let text = edit(&base, &from, &to);
        agent_refused_at(&text, &policy, at);
        assert!(load(&operator(&text), &policy).is_ok(), "{at}");
    }
}

/// An operator's configuration is not held to the agent rules: images
/// outside the catalogue, exclusions, limits and bounds above every
/// maximum load under an empty policy and under a strict one.
#[test]
fn operator_config_ignores_agent_rules() {
    let text = edit(
        &edit(
            VALID,
            "image = \"library/node\"",
            "image = \"docker.io/library/node\"",
        ),
        "report_bytes = 33554432",
        "report_bytes = 268435456",
    );
    let tight = LoadPolicy::new(
        &[],
        &[],
        PodLimits {
            memory_bytes: 1,
            processes: 1,
            cpu_millis: 1,
            workspace_bytes: 1,
            workspace_inodes: 1,
            tmp_bytes: 1,
            shm_bytes: 1,
        },
        Limits {
            wall_ms: 1,
            output_bytes: 1,
        },
    )
    .expect("a policy");
    for policy in [LoadPolicy::default(), tight] {
        let loaded = load(&operator(&text), &policy).expect("the operator's loads");
        assert_eq!(loaded.origin, ImageOrigin::Operator);
        assert!(!loaded.tests.suites[0].exclude[1].is_empty());
    }
}

/// The policy the env builder's acceptance runs under (#14, PR 7): the
/// images the fixture and Cal.diy pin, the union of the hand
/// configurations' egress, and Cal.diy's largest limits and bounds.
fn acceptance_policy() -> LoadPolicy {
    LoadPolicy::new(
        &[
            "registry.yarnpkg.com:443",
            "binaries.prisma.sh:443",
            "registry.npmjs.org:443",
        ],
        &[
            catalogue(
                "library/node",
                "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb",
            ),
            catalogue(
                "library/postgres",
                "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac",
            ),
        ],
        PodLimits {
            memory_bytes: 12_884_901_888,
            processes: 1024,
            cpu_millis: 4000,
            workspace_bytes: 6_442_450_944,
            workspace_inodes: 1_000_000,
            tmp_bytes: 5_368_709_120,
            shm_bytes: 67_108_864,
        },
        Limits {
            wall_ms: 2_400_000,
            output_bytes: 33_554_432,
        },
    )
    .expect("the acceptance policy")
}

/// The node fixture and Cal.diy's hand configuration without its two
/// exclusion lines pass the agent rules as an agent's under the
/// acceptance policy; the committed Cal.diy, which ADR-071 gave an
/// exclusion, is `Config` naming it.
#[test]
fn cal_diy_and_fixture_pass_agent_rules_as_agent() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |rel: &str| {
        let path = root.join(rel);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    let policy = acceptance_policy();
    let fixture = read("crates/boneli-acceptance/fixtures/replica-node/replica.toml");
    load(&agent(&fixture), &policy).expect("the fixture as an agent's");
    let shipped = read("replicas/cal-diy.toml");
    // The exclusions; its two code checks are within the policy's
    // `max_command`, so they load as an agent's (ADR-080, D7).
    let cal = shipped;
    let excluded = agent_refused_at(&cal, &policy, "tests.suite[2].exclude_amd64");
    assert!(excluded.contains("agent"), "{excluded}");
    let lines: Vec<&str> = cal.lines().collect();
    let without: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.starts_with("exclude_amd64 = ") && !l.starts_with("exclude_arm64 = "))
        .filter(|l| !l.starts_with("excluded_files_amd64 = "))
        .filter(|l| !l.starts_with("excluded_files_arm64 = "))
        .collect();
    assert_eq!(
        lines.len() - without.len(),
        4,
        "two exclusion lines and two excluded-file lines"
    );
    let loaded = load(&agent(&without.join("\n")), &policy).expect("Cal.diy as an agent's");
    assert_eq!(loaded.checks.declared().count(), 2);
    assert!(
        loaded
            .tests
            .suites
            .iter()
            .all(|s| s.exclude.iter().all(Vec::is_empty))
    );
}

/// The 11 lint scopes of Cal.diy at the pinned commit: the packages whose
/// `lint` script turbo's `lint` task runs, with the folder that script
/// names (#233).
const CAL_DIY_LINT_SCOPES: [&str; 11] = [
    "apps/web",
    "packages/app-store",
    "packages/coss-ui/src",
    "packages/embeds/embed-core/src",
    "packages/embeds/embed-react/src",
    "packages/embeds/embed-snippet/src",
    "packages/features",
    "packages/lib",
    "packages/testing",
    "packages/trpc",
    "packages/ui",
];

/// The typecheck's paths (ADR-075, known limits 3 and 4): the `extends`
/// chain, what setup's `prisma generate` executes, its other `.env` and
/// its configuration file, by every name Prisma 6.16.1 looks for.
const CAL_DIY_TYPECHECK_PATHS: [&str; 40] = [
    "packages/tsconfig/base.json",
    "packages/tsconfig/nextjs.json",
    "packages/tsconfig/react-library.json",
    "packages/prisma/schema.prisma",
    "packages/prisma/run-enum-generator.js",
    "packages/prisma/enum-generator.ts",
    "prisma/.env",
    ".config",
    "prisma.config",
    "prisma.config.js",
    "prisma.config.ts",
    "prisma.config.mjs",
    "prisma.config.cjs",
    "prisma.config.mts",
    "prisma.config.cts",
    "prisma.config.json",
    "prisma.config.jsonc",
    "prisma.config.json5",
    "prisma.config.yaml",
    "prisma.config.yml",
    "prisma.config.toml",
    "package.yaml",
    ".prettierrc",
    ".prettierrc.json",
    ".prettierrc.yaml",
    ".prettierrc.yml",
    ".prettierrc.json5",
    ".prettierrc.js",
    ".prettierrc.ts",
    ".prettierrc.mjs",
    ".prettierrc.mts",
    ".prettierrc.cjs",
    ".prettierrc.cts",
    "prettier.config.js",
    "prettier.config.ts",
    "prettier.config.mjs",
    "prettier.config.mts",
    "prettier.config.cjs",
    "prettier.config.cts",
    ".prettierrc.toml",
];

/// The root names Prettier searches from the working folder, as
/// `prettier.resolveConfig` does in `prisma-kysely` (Prettier 2.8.7's
/// `resolve-config.js` and 3.6.2's `config-searcher.js` search places;
/// `package.json` is refused at any depth).
const PRETTIER_ROOT_NAMES: [&str; 20] = [
    "package.json",
    "package.yaml",
    ".prettierrc",
    ".prettierrc.json",
    ".prettierrc.yaml",
    ".prettierrc.yml",
    ".prettierrc.json5",
    ".prettierrc.js",
    ".prettierrc.ts",
    ".prettierrc.mjs",
    ".prettierrc.mts",
    ".prettierrc.cjs",
    ".prettierrc.cts",
    "prettier.config.js",
    "prettier.config.ts",
    "prettier.config.mjs",
    "prettier.config.mts",
    "prettier.config.cjs",
    "prettier.config.cts",
    ".prettierrc.toml",
];

/// Cal.diy declares both checks as #233 measured them: lint before
/// setup, typecheck after it, the findings codes, the limits and the
/// exact paths.
#[test]
fn cal_diy_declares_its_checks() {
    let config = cal_diy();
    let lint = config.checks.lint.as_ref().expect("lint");
    let typecheck = config.checks.typecheck.as_ref().expect("typecheck");
    assert!(!lint.after_setup);
    assert!(typecheck.after_setup);
    assert_eq!((lint.failure_exit, typecheck.failure_exit), (1, 2));
    // 6.2 × the slowest measured run (5.6 s, 168.1 s), rounded up to a
    // whole minute (ADR-075 D5).
    assert_eq!(
        (lint.limits.wall_ms, lint.limits.output_bytes),
        (60_000, 8_388_608)
    );
    assert_eq!(
        (typecheck.limits.wall_ms, typecheck.limits.output_bytes),
        (1_080_000, 8_388_608)
    );
    assert_eq!(config.run_limits.memory_bytes, 8 << 30);
    let names = |paths: &[RelativePath]| -> Vec<String> {
        paths.iter().map(|p| String::from(p.as_str())).collect()
    };
    assert_eq!(names(&lint.config_paths), ["biome.json"]);
    assert_eq!(names(&typecheck.config_paths), CAL_DIY_TYPECHECK_PATHS);
    let args: Vec<String> = lint.run.args.iter().filter_map(|a| a.literal()).collect();
    assert_eq!(args.len(), lint.run.args.len(), "a literal command");
    assert_eq!(lint.run.program, "/usr/local/bin/node");
    assert_eq!(
        args[..5],
        [
            "/workspace/node_modules/@biomejs/biome/bin/biome",
            "lint",
            "--colors=off",
            "--diagnostic-level=error",
            "--max-diagnostics=1889"
        ]
    );
    assert_eq!(args[5..], CAL_DIY_LINT_SCOPES);
    assert!(!args.iter().any(|a| a == "--error-on-warnings"));
    // The script runs the two trpc builds, then the 7 `--noEmit` runs one
    // at a time, without build info and escape codes.
    assert_eq!(typecheck.run.program, "/bin/sh");
    let script = typecheck.run.args[1].literal().expect("a literal script");
    assert_eq!(typecheck.run.args[0].literal().as_deref(), Some("-c"));
    for part in [
        "packages/trpc/tsconfig.server.json packages/trpc/tsconfig.react.json",
        "apps/web packages/app-store packages/ui packages/coss-ui packages/embeds/embed-core \
         packages/embeds/embed-react packages/embeds/embed-snippet",
        "--noEmit --pretty false --incremental false --project $p/tsconfig.json",
        "case $s in 0) ;; 2) f=2 ;; *) exit $s ;; esac",
        "exit $f",
    ] {
        assert!(script.contains(part), "{part:?} in {script:?}");
    }
    // Both loops map tsc's findings code 2 (measured with and without
    // emit) to the failure exit and end at once on any other code.
    assert_eq!(
        script
            .matches("case $s in 0) ;; 2) f=2 ;; *) exit $s ;; esac")
            .count(),
        2,
        "{script}"
    );
    let environment = |spec: &crate::config::CodeCheckSpec| -> Vec<(String, String)> {
        spec.environment
            .0
            .iter()
            .map(|(k, v)| (k.clone(), v.literal().expect("a literal")))
            .collect()
    };
    assert!(environment(lint).contains(&(String::from("HOME"), String::from("/tmp"))));
    assert!(environment(typecheck).contains(&(
        String::from("NODE_OPTIONS"),
        String::from("--max-old-space-size=6144")
    )));
}

/// Setup's inputs are runner paths, the guard keeps the base link, and
/// nothing the gate needs to leave to the tests is taken: `runner_paths()`
/// holds Prisma's configuration names (also beneath `.config`), its other
/// `.env` and the schema, but not the client's own `packages/prisma/index.ts`,
/// and the guard is the setup step right before `prisma generate`.
#[test]
fn cal_diy_runner_paths_cover_setup_inputs() {
    let config = cal_diy();
    let runner: Vec<String> = config
        .runner_paths()
        .iter()
        .map(|p| String::from(p.as_str()))
        .collect();
    let covered = |path: &str| {
        runner.iter().any(|r| {
            path == r
                || path
                    .strip_prefix(r.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };
    for path in [
        "prisma.config.ts",
        ".config/prisma.ts",
        "prisma/.env",
        "packages/prisma/schema.prisma",
        "biome.json",
        ".env",
    ] {
        assert!(covered(path), "{path} in {runner:?}");
    }
    // `prisma-kysely` resolves Prettier's configuration from
    // `/workspace` during `prisma generate`.
    for name in PRETTIER_ROOT_NAMES {
        assert!(
            covered(name) || name == "package.json",
            "{name} in {runner:?}"
        );
    }
    for path in [
        "packages/prisma/index.ts",
        "packages/prisma/.env",
        "packages/prisma",
    ] {
        assert!(!covered(path), "{path} in {runner:?}");
    }
    // No runner path is a folder above the base link: that would refuse
    // every gate (ADR-065, D5).
    assert!(
        !runner
            .iter()
            .any(|r| "packages/prisma/.env".starts_with(&format!("{r}/"))),
        "{runner:?}"
    );
    let generate = config
        .setup
        .iter()
        .position(|s| {
            s.run
                .args
                .iter()
                .any(|a| a.literal().as_deref() == Some("generate"))
        })
        .expect("prisma generate");
    assert!(generate > 0);
    let guard = &config.setup[generate - 1];
    assert_eq!(guard.run.program, "/bin/sh");
    let script = guard.run.args[1].literal().expect("a literal guard");
    assert!(
        script.contains("[ -L packages/prisma/.env ]")
            && script.contains("\"$(readlink packages/prisma/.env)\" = ../../.env"),
        "{script}"
    );
}

fn twenty() -> Config {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/twenty.toml");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    load(
        &ReplicaConfig {
            bytes,
            origin: ImageOrigin::Operator,
        },
        &LoadPolicy::default(),
    )
    .expect("the shipped twenty.toml loads")
}

/// The modules setup's vite builds import without an extension (ADR-077,
/// D6, from the trace of replica-acceptance runs 49349497071 and
/// 49377800816 and the files at the pin).
const TWENTY_EXTENSIONLESS: [&str; 9] = [
    "packages/twenty-client-sdk/vite.shared",
    "packages/twenty-shared/vite.bundled-source-plugin",
    "packages/twenty-ui/build-tools/twentyUiCascadeLayerName",
    "packages/twenty-ui/build-tools/wrapInTwentyUiCascadeLayer",
    "packages/twenty-ui/design-tokens/themeCssFileNameByScheme",
    "packages/twenty-ui/src/utilities/utils/isDefined",
    "packages/twenty-shared/src/translations/constants/AppLocales",
    "packages/twenty-shared/src/translations/constants/SourceLocale",
    "packages/twenty-shared/src/translations/utils/getLocaleTextDirection",
];

/// The extensions a resolver tries for an import without one, in its
/// order, each after the bare name (ADR-077, D6): rolldown's default,
/// which bundles a vite configuration; vite's `DEFAULT_EXTENSIONS`, for a
/// library build's modules; Node's CommonJS `require`. The same table as
/// the setup trace's in `boneli-acceptance` (`tests/replica/twenty.rs`).
const RESOLVER_ORDERS: [&[&str]; 3] = [
    &[".tsx", ".ts", ".jsx", ".js", ".json"],
    &[".mjs", ".js", ".mts", ".ts", ".jsx", ".tsx", ".json"],
    &[".js", ".json", ".node"],
];

/// The names a resolver finds before `path` when an import names it
/// without an extension: the bare name first, then each name whose
/// extension comes before `path`'s in an order that holds it.
fn resolver_shadows(path: &str) -> Vec<String> {
    let last = path.rsplit('/').next().unwrap_or(path);
    let Some(dot) = last.rfind('.').filter(|&at| at > 0) else {
        return Vec::new();
    };
    let extension = &last[dot..];
    let stem = &path[..path.len() - extension.len()];
    let mut found = Vec::new();
    for order in RESOLVER_ORDERS {
        if let Some(at) = order.iter().position(|e| *e == extension) {
            let names = core::iter::once(String::new())
                .chain(order[..at].iter().map(|e| String::from(*e)))
                .map(|e| format!("{stem}{e}"));
            for name in names {
                if !found.contains(&name) {
                    found.push(name);
                }
            }
        }
    }
    found
}

/// The names setup's tools looked up in each folder and found missing in
/// the trace of replica-acceptance run 49457503766, the same on both legs
/// (ADR-077, D6): postcss, prettier, browserslist and svgr
/// configurations, `.env` files, `.config.*`, `lerna.json` and
/// `deno.json`. A fix that adds one would change what setup loads.
const TWENTY_SETUP_LOOKUPS: [(&str, &[&str]); 8] = [
    (
        "",
        &[
            ".browserslistrc",
            ".postcssrc",
            ".postcssrc.cjs",
            ".postcssrc.cts",
            ".postcssrc.js",
            ".postcssrc.json",
            ".postcssrc.mjs",
            ".postcssrc.mts",
            ".postcssrc.ts",
            ".postcssrc.yaml",
            ".postcssrc.yml",
            "lerna.json",
            "postcss.config.cjs",
            "postcss.config.cts",
            "postcss.config.js",
            "postcss.config.mjs",
            "postcss.config.mts",
            "postcss.config.ts",
        ],
    ),
    (
        "packages",
        &[
            ".browserslistrc",
            ".postcssrc",
            ".postcssrc.cjs",
            ".postcssrc.cts",
            ".postcssrc.js",
            ".postcssrc.json",
            ".postcssrc.mjs",
            ".postcssrc.mts",
            ".postcssrc.ts",
            ".postcssrc.yaml",
            ".postcssrc.yml",
            ".prettierrc",
            ".prettierrc.cjs",
            ".prettierrc.cts",
            ".prettierrc.js",
            ".prettierrc.json",
            ".prettierrc.json5",
            ".prettierrc.mjs",
            ".prettierrc.mts",
            ".prettierrc.toml",
            ".prettierrc.ts",
            ".prettierrc.yaml",
            ".prettierrc.yml",
            "deno.json",
            "lerna.json",
            "postcss.config.cjs",
            "postcss.config.cts",
            "postcss.config.js",
            "postcss.config.mjs",
            "postcss.config.mts",
            "postcss.config.ts",
            "prettier.config.cjs",
            "prettier.config.cts",
            "prettier.config.js",
            "prettier.config.mjs",
            "prettier.config.mts",
            "prettier.config.ts",
        ],
    ),
    (
        "packages/twenty-client-sdk",
        &[
            ".env",
            ".env.local",
            ".env.production",
            ".env.production.local",
            ".postcssrc",
            ".postcssrc.cjs",
            ".postcssrc.cts",
            ".postcssrc.js",
            ".postcssrc.json",
            ".postcssrc.mjs",
            ".postcssrc.mts",
            ".postcssrc.ts",
            ".postcssrc.yaml",
            ".postcssrc.yml",
            "deno.json",
            "lerna.json",
            "postcss.config.cjs",
            "postcss.config.cts",
            "postcss.config.js",
            "postcss.config.mjs",
            "postcss.config.mts",
            "postcss.config.ts",
        ],
    ),
    (
        "packages/twenty-emails",
        &[
            ".config.cjs",
            ".config.js",
            ".config.json",
            ".config.mjs",
            ".config.ts",
            ".config.yaml",
            ".config.yml",
            ".env",
            ".env.local",
            ".env.production",
            ".env.production.local",
            ".postcssrc",
            ".postcssrc.cjs",
            ".postcssrc.cts",
            ".postcssrc.js",
            ".postcssrc.json",
            ".postcssrc.mjs",
            ".postcssrc.mts",
            ".postcssrc.ts",
            ".postcssrc.yaml",
            ".postcssrc.yml",
            "deno.json",
            "lerna.json",
            "postcss.config.cjs",
            "postcss.config.cts",
            "postcss.config.js",
            "postcss.config.mjs",
            "postcss.config.mts",
            "postcss.config.ts",
        ],
    ),
    (
        "packages/twenty-sdk",
        &[
            ".env",
            ".env.local",
            ".env.production",
            ".env.production.local",
            ".postcssrc",
            ".postcssrc.cjs",
            ".postcssrc.cts",
            ".postcssrc.js",
            ".postcssrc.json",
            ".postcssrc.mjs",
            ".postcssrc.mts",
            ".postcssrc.ts",
            ".postcssrc.yaml",
            ".postcssrc.yml",
            "deno.json",
            "lerna.json",
            "postcss.config.cjs",
            "postcss.config.cts",
            "postcss.config.js",
            "postcss.config.mjs",
            "postcss.config.mts",
            "postcss.config.ts",
        ],
    ),
    (
        "packages/twenty-shared",
        &[
            ".env",
            ".env.local",
            ".env.production",
            ".env.production.local",
            ".postcssrc",
            ".postcssrc.cjs",
            ".postcssrc.cts",
            ".postcssrc.js",
            ".postcssrc.json",
            ".postcssrc.mjs",
            ".postcssrc.mts",
            ".postcssrc.ts",
            ".postcssrc.yaml",
            ".postcssrc.yml",
            "deno.json",
            "lerna.json",
            "postcss.config.cjs",
            "postcss.config.cts",
            "postcss.config.js",
            "postcss.config.mjs",
            "postcss.config.mts",
            "postcss.config.ts",
        ],
    ),
    (
        "packages/twenty-ui",
        &[
            ".browserslistrc",
            ".config.cjs",
            ".config.js",
            ".config.json",
            ".config.mjs",
            ".config.ts",
            ".config.yaml",
            ".config.yml",
            ".env",
            ".env.local",
            ".env.production",
            ".env.production.local",
            "deno.json",
            "lerna.json",
        ],
    ),
    ("packages/twenty-ui/src/assets/icons", &[".svgrrc"]),
];

#[test]
fn twenty_runner_paths_cover_setup_inputs() {
    let config = twenty();
    let runner: Vec<String> = config
        .runner_paths()
        .iter()
        .map(|p| String::from(p.as_str()))
        .collect();
    let covered = |path: &str| {
        runner.iter().any(|r| {
            path == r
                || path
                    .strip_prefix(r.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };
    // Every vite build of setup: its configuration, named by `-c` or
    // vite's default name, and the default names vite tries before
    // `vite.config.ts`; then every name a resolver finds before the
    // configuration were it imported without an extension (the trace
    // derives the same from everything setup executed, the `package.json`
    // files a configuration loads included).
    let mut builds = 0;
    let mut derived = 0;
    for step in &config.setup {
        let Some(script) = step.run.args.get(1).and_then(|a| a.literal()) else {
            continue;
        };
        if !script.contains("vite/bin/vite.js build") {
            continue;
        }
        builds += 1;
        let package = script
            .strip_prefix("cd ")
            .and_then(|s| s.split_once(" && "))
            .map(|(dir, _)| dir.to_owned())
            .expect("a vite step starts in its package");
        let named = script
            .split_once(" build -c ")
            .map(|(_, file)| file.trim().to_owned());
        let configuration = match named {
            Some(file) => {
                assert!(covered(&format!("{package}/{file}")), "{script}");
                format!("{package}/{file}")
            }
            None => {
                for name in ["vite.config.js", "vite.config.mjs", "vite.config.ts"] {
                    assert!(covered(&format!("{package}/{name}")), "{package}/{name}");
                }
                format!("{package}/vite.config.ts")
            }
        };
        for shadow in resolver_shadows(&configuration) {
            assert!(covered(&shadow), "{shadow}, before {configuration}");
            derived += 1;
        }
    }
    assert_eq!(builds, 13);
    assert_eq!(derived, 13 * 5);
    // What those configurations import, the sources setup executes and the
    // names that resolve before `.ts`: rolldown's order for a bundled
    // configuration (`.tsx` first) and vite's for a library build (`.mjs`,
    // `.js`, `.mts` first).
    for module in TWENTY_EXTENSIONLESS {
        let file = format!("{module}.ts");
        assert!(covered(&file), "{file}");
        let shadows = resolver_shadows(&file);
        // The bare name, which every resolver tries before an extension
        // (review run 2 of #205's part 2), then `.tsx`, `.mjs`, `.js`,
        // `.mts`.
        assert_eq!(shadows.first(), Some(&String::from(module)));
        for name in ["", ".tsx", ".mjs", ".js", ".mts"] {
            assert!(
                shadows.contains(&format!("{module}{name}")),
                "{module}{name}"
            );
        }
        for shadow in shadows {
            assert!(covered(&shadow), "{shadow}");
        }
    }
    // Every source file the list names, which setup compiles and then
    // executes (twenty-ui's `isDefined.ts` and twenty-shared's 4
    // translations sources, built into the `dist` files lingui loads):
    // the names a resolver finds before it, whatever its importer writes.
    // The trace cannot see these, since the library build's lookups are
    // native; a source a pin bump adds to the build is found by reading
    // its imports again (ADR-077, D6).
    let sources: Vec<&String> = runner
        .iter()
        .filter(|r| r.contains("/src/") && r.ends_with(".ts"))
        .collect();
    assert_eq!(sources.len(), 5, "{sources:?}");
    for source in sources {
        for shadow in resolver_shadows(source) {
            assert!(covered(&shadow), "{shadow}, before {source}");
        }
    }
    for path in [
        "packages/twenty-shared/src/translations/index.ts",
        "packages/twenty-emails/lingui.config.ts",
        "packages/twenty-shared/tsconfig.json",
        "packages/twenty-shared/tsconfig.lib.json",
        "packages/twenty-ui/tsconfig.json",
        "packages/twenty-ui/tsconfig.lib.json",
        "packages/twenty-ui/src/assets/icons/.svgrrc.json",
        "tsconfig.base.json",
        "packages/twenty-server/jest.config.mjs",
    ] {
        assert!(covered(path), "{path} in {runner:?}");
    }
    // What the setup builds write is no runner path: the gates refuse an
    // open that adds one (ADR-079, R2) and judge that output by what the
    // open changed or added instead (ADR-077, D6). The plugin bundle the
    // lint loads is the prepare's, sealed, and a configuration path of the
    // lint (#291, ADR-102 D3).
    let sealed: Vec<&str> = config
        .prepare
        .seal
        .paths
        .iter()
        .map(|p| p.as_str())
        .collect();
    assert_eq!(sealed, ["packages/twenty-oxlint-rules/dist"]);
    for r in &runner {
        assert!(
            !r.split('/').any(|c| c == "dist") || sealed.contains(&r.as_str()),
            "{r}: setup's output"
        );
    }
    let mut lookups = 0;
    for (folder, names) in TWENTY_SETUP_LOOKUPS {
        for name in names {
            let path = if folder.is_empty() {
                (*name).to_owned()
            } else {
                format!("{folder}/{name}")
            };
            assert!(covered(&path), "{path} in {runner:?}");
            lookups += 1;
        }
    }
    assert_eq!(lookups, 165);
    // Named files, never a source tree: the rest of each package stays
    // open to a fix.
    for path in [
        "packages/twenty-ui/src/index.ts",
        "packages/twenty-ui/src/utilities/utils/isNull.ts",
        "packages/twenty-shared/src/index.ts",
        "packages/twenty-shared/src/translations/types/TextDirection.ts",
        "packages/twenty-shared/src/utils/index.ts",
        "packages/twenty-server/src/main.ts",
    ] {
        assert!(!covered(path), "{path} in {runner:?}");
    }
    // A listed name without an extension is the bare name of a listed
    // file, never a folder of sources.
    let listed: Vec<&str> = config
        .tests
        .listed_runner_paths
        .iter()
        .map(|p| p.as_str())
        .collect();
    for r in &listed {
        let last = r.rsplit('/').next().unwrap_or(r);
        assert!(
            *r == "boneli-tools"
                || last.contains('.')
                || listed.iter().any(|other| {
                    other
                        .strip_prefix(*r)
                        .is_some_and(|rest| rest.starts_with('.') && !rest.contains('/'))
                }),
            "{r} names a folder"
        );
    }
}

// ------------------------------------- excluded files (#17, ADR-065 D7, D8)

/// One architecture's exclusion arguments, whatever files they name: the
/// loader reads only their shape (ADR-058, D5).
fn exclude_args(arch: &str) -> String {
    format!("exclude_{arch} = [\"--exclude\", \"src/excluded.test.ts\"]\n")
}

/// One architecture's `excluded_files` key with `list`, the inside of the
/// TOML array as written.
fn files_key(arch: &str, list: &str) -> String {
    format!("excluded_files_{arch} = [{list}]\n")
}

/// Both keys of one architecture.
fn excludes(arch: &str, list: &str) -> String {
    exclude_args(arch) + &files_key(arch, list)
}

/// [`VALID`] without its exclusion, with `max_live_copies = copies`,
/// `unit` added to the unit suite's keys and, when `timezone` is set, the
/// timezone suite before it with those keys added.
fn with_excluded(unit: &str, timezone: Option<&str>, copies: u64) -> String {
    let text = edit(
        &agent_valid(),
        "max_live_copies = 4",
        &format!("max_live_copies = {copies}"),
    );
    let text = edit(
        &text,
        "wall_ms = 2400000\n",
        &format!("{unit}wall_ms = 2400000\n"),
    );
    match timezone {
        None => text,
        Some(keys) => {
            let suite = edit(
                TIMEZONE_SUITE,
                "wall_ms = 600000\n",
                &format!("{keys}wall_ms = 600000\n"),
            );
            edit(&text, "[[tests.suite]]", &format!("{suite}[[tests.suite]]"))
        }
    }
}

/// `text` without `[data]` and the variable that names its copy.
fn without_data(text: &str) -> String {
    let data = &text[text.find("[data]").expect("data")..text.find("[tests]").expect("tests")];
    let text = edit(
        &edit(text, data, ""),
        ", DATABASE_URL = \"{database_url}\"",
        "",
    );
    // A declared server is the database of `[data]` (ADR-097, D1): the
    // service goes with it.
    let service =
        &text[text.find("[[service]]").expect("service")..text.find("[prepare]").expect("prepare")];
    edit(&text, service, "")
}

/// The files of `arch` as [`crate::config::Tests::excluded_files`] gives
/// them: (suite, files).
fn listed(config: &Config, arch: Arch) -> Vec<(String, Vec<String>)> {
    config
        .tests
        .excluded_files(arch)
        .into_iter()
        .map(|e| {
            let files = e.files.iter().map(|p| String::from(p.as_str())).collect();
            (e.suite, files)
        })
        .collect()
}

/// `excluded_files_*` is set exactly where the same architecture's
/// `exclude_*` is, never empty, and every entry is a canonical relative
/// path that does not start with `-`, listed once by one suite; each
/// refusal is `Config` at the key. A look-alike is taken as written: the
/// fix gate finds it absent at the base (part 3b).
#[test]
fn excluded_files_rules() {
    let one = "\"src/x.test.ts\"";
    let at = |arch: &str| format!("tests.suite[0].excluded_files_{arch}");
    // Each key without the other, on either side.
    let detail = refused_at(
        &with_excluded(&exclude_args("amd64"), None, 4),
        &at("amd64"),
    );
    assert!(
        detail.contains("missing") && detail.contains("exclude_amd64"),
        "{detail}"
    );
    let detail = refused_at(
        &with_excluded(&files_key("amd64", one), None, 4),
        &at("amd64"),
    );
    assert!(detail.contains("exclude_amd64 is not"), "{detail}");
    // The arm64 list with only the amd64 exclusion: the amd64 list is
    // missing first, and with it in place the arm64 list stands alone.
    let arm_files = files_key("arm64", one);
    refused_at(
        &with_excluded(&(exclude_args("amd64") + &arm_files), None, 4),
        &at("amd64"),
    );
    refused_at(
        &with_excluded(&(excludes("amd64", one) + &arm_files), None, 4),
        &at("arm64"),
    );
    let detail = refused_at(
        &with_excluded(&excludes("amd64", ""), None, 4),
        &at("amd64"),
    );
    assert!(detail.contains("0 entries"), "{detail}");
    // Entries.
    for entry in [
        r#""./a.test.ts""#,
        r#""/workspace/a.test.ts""#,
        r#""a//b.test.ts""#,
        r#""../a.test.ts""#,
        r#""a\\b.test.ts""#,
        r#""""#,
        r#"" ""#,
        r#""a\u0000.test.ts""#,
        r#""-a.test.ts""#,
        "1",
    ] {
        refused_at(
            &with_excluded(&excludes("amd64", entry), None, 4),
            &format!("{}[0]", at("amd64")),
        );
    }
    let detail = refused_at(
        &with_excluded(&excludes("amd64", "\"-a.test.ts\""), None, 4),
        &at("amd64"),
    );
    assert!(detail.contains("option"), "{detail}");
    let detail = refused_at(
        &with_excluded(&excludes("amd64", &format!("{one}, {one}")), None, 5),
        &format!("{}[1]", at("amd64")),
    );
    assert!(detail.contains("twice"), "{detail}");
    // One file in two suites: the timezone suite routes it, the unit
    // suite lists it too.
    let tz = "\"src/x.timezone.test.ts\"";
    let detail = refused_at(
        &with_excluded(&excludes("amd64", tz), Some(&excludes("amd64", tz)), 4),
        "tests.suite[1].excluded_files_amd64[0]",
    );
    assert!(detail.contains("\"timezone\" too"), "{detail}");
    // Look-alikes: a Cyrillic `а`, a directory name with a trailing
    // space. Both still end with the suite's suffix.
    for alike in ["src/flаky.test.ts", "src /x.test.ts"] {
        let c = accepted(&with_excluded(
            &excludes("amd64", &format!("\"{alike}\"")),
            None,
            4,
        ));
        assert_eq!(
            listed(&c, Arch::Amd64),
            [(String::from("unit"), vec![String::from(alike)])]
        );
    }
}

/// A file routes to the first suite in file order with a suffix it ends
/// with, and only the suite it routes to may list it (#17, ADR-065 D7).
#[test]
fn excluded_files_route_to_their_suite() {
    // Listed under unit, routed to the timezone suite before it.
    let detail = refused_at(
        &with_excluded(
            &excludes("amd64", "\"src/x.timezone.test.ts\""),
            Some(""),
            4,
        ),
        "tests.suite[1].excluded_files_amd64[0]",
    );
    assert!(
        detail.contains("routes to the suite \"timezone\", not to \"unit\""),
        "{detail}"
    );
    // A file no suffix takes.
    let detail = refused_at(
        &with_excluded(&excludes("amd64", "\"src/a.spec.ts\""), None, 4),
        "tests.suite[0].excluded_files_amd64[0]",
    );
    assert!(detail.contains("routes to no suite"), "{detail}");
    // Each suite its own, in file order.
    let c = accepted(&with_excluded(
        &excludes("amd64", "\"src/y.test.ts\""),
        Some(&excludes("amd64", "\"src/x.timezone.test.ts\"")),
        5,
    ));
    assert_eq!(
        listed(&c, Arch::Amd64),
        [
            (
                String::from("timezone"),
                vec![String::from("src/x.timezone.test.ts")]
            ),
            (String::from("unit"), vec![String::from("src/y.test.ts")]),
        ]
    );
    assert!(listed(&c, Arch::Arm64).is_empty());
}

/// At most [`MAX_EXCLUDED_FILES`] files over all suites of one
/// architecture; the other architecture counts apart (#17, ADR-065 D8).
#[test]
fn excluded_files_bound() {
    assert_eq!(MAX_EXCLUDED_FILES, 5);
    let unit = |n: usize, from: usize| {
        (from..from + n)
            .map(|k| format!("\"src/f{k}.test.ts\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tz = |n: usize| {
        (0..n)
            .map(|k| format!("\"src/t{k}.timezone.test.ts\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let five = accepted(&with_excluded(&excludes("amd64", &unit(5, 0)), None, 8));
    assert_eq!(listed(&five, Arch::Amd64)[0].1.len(), 5);
    let detail = refused_at(
        &with_excluded(&excludes("amd64", &unit(6, 0)), None, 8),
        "tests.suite[0].excluded_files_amd64",
    );
    assert!(detail.contains("6 entries"), "{detail}");
    // Six over two suites.
    let detail = refused_at(
        &with_excluded(
            &excludes("amd64", &unit(3, 0)),
            Some(&excludes("amd64", &tz(3))),
            8,
        ),
        "tests.suite[1].excluded_files_amd64",
    );
    assert!(detail.contains("6 files for amd64"), "{detail}");
    let split = accepted(&with_excluded(
        &excludes("amd64", &unit(3, 0)),
        Some(&excludes("amd64", &tz(2))),
        8,
    ));
    assert_eq!(listed(&split, Arch::Amd64).len(), 2);
    // Four on amd64 and three on arm64.
    let both = accepted(&with_excluded(
        &(excludes("amd64", &unit(4, 0)) + &excludes("arm64", &unit(3, 10))),
        None,
        7,
    ));
    assert_eq!(listed(&both, Arch::Amd64)[0].1.len(), 4);
    assert_eq!(listed(&both, Arch::Arm64)[0].1.len(), 3);
}

/// With `[data]`, `max_live_copies` is at least 3 plus the excluded files
/// of each architecture: the fix gate's last pod holds the test's two
/// runs, the baseline and one copy per excluded file (#17, ADR-065 D8). Without
/// `[data]` there are no copies to bound.
#[test]
fn excluded_files_need_live_copies() {
    let files = |n: usize| {
        (0..n)
            .map(|k| format!("\"src/f{k}.test.ts\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let keys = |n: usize| {
        if n == 0 {
            String::new()
        } else {
            excludes("amd64", &files(n))
        }
    };
    for (copies, n, loads) in [
        (2, 0, false),
        (3, 0, true),
        (3, 1, false),
        (4, 1, true),
        (7, 5, false),
        (8, 5, true),
    ] {
        let text = with_excluded(&keys(n), None, copies);
        if loads {
            accepted(&text);
        } else {
            refused_at(&text, "data.max_live_copies");
        }
    }
    let detail = refused_at(&with_excluded(&keys(1), None, 3), "data.max_live_copies");
    assert!(
        detail.contains("below 4") && detail.contains("amd64"),
        "{detail}"
    );
    // Each architecture apart: one file on each needs 4, not 5.
    accepted(&with_excluded(
        &(excludes("amd64", &files(1)) + &excludes("arm64", &files(1))),
        None,
        4,
    ));
    refused_at(
        &with_excluded(&excludes("arm64", &files(2)), None, 4),
        "data.max_live_copies",
    );
    // Without data, five files load.
    let c = accepted(&without_data(&with_excluded(&keys(5), None, 3)));
    assert!(c.data.is_none());
    assert_eq!(listed(&c, Arch::Amd64)[0].1.len(), 5);
}

/// An agent's configuration lists no excluded file: with both keys it is
/// refused at the exclusion, with the list alone at the list (ADR-072
/// D2, ADR-065 D7).
#[test]
fn agent_config_lists_no_excluded_file() {
    let policy = valid_policy();
    let both = with_excluded(&excludes("amd64", "\"src/x.test.ts\""), None, 4);
    assert!(load(&operator(&both), &policy).is_ok());
    agent_refused_at(&both, &policy, "tests.suite[0].exclude_amd64");
    let alone = with_excluded(&files_key("amd64", "\"src/x.test.ts\""), None, 4);
    agent_refused_at(&alone, &policy, "tests.suite[0].excluded_files_amd64");
    // VALID's arm64 pair as an agent's: the exclusion first.
    agent_refused_at(VALID, &policy, "tests.suite[0].exclude_arm64");
}

/// The canonical form keeps both lists, different per architecture and
/// per suite, in order (ADR-072 D5, ADR-065 D7).
#[test]
fn render_round_trips_excluded_files() {
    let text = with_excluded(
        &(excludes("amd64", "\"src/b.test.ts\", \"src/a.test.ts\"")
            + &excludes("arm64", "\"src/c.test.ts\"")),
        Some(&excludes("arm64", "\"src/t.timezone.test.ts\"")),
        5,
    );
    let config = accepted(&text);
    let canonical = crate::render::render(&config);
    assert!(
        canonical.contains("excluded_files_amd64 = [\"src/b.test.ts\", \"src/a.test.ts\"]"),
        "{canonical}"
    );
    assert!(
        canonical.contains("excluded_files_arm64 = [\"src/t.timezone.test.ts\"]"),
        "{canonical}"
    );
    let again = accepted(&canonical);
    assert_eq!(again, config);
    assert_eq!(crate::render::render(&again), canonical);
    assert_eq!(
        listed(&again, Arch::Arm64),
        [
            (
                String::from("timezone"),
                vec![String::from("src/t.timezone.test.ts")]
            ),
            (String::from("unit"), vec![String::from("src/c.test.ts")]),
        ]
    );
}

// ---------------------------------------------- the declared part (ADR-125)

/// The `baseline_files` line with `list` between its brackets.
fn part_key(list: &str) -> String {
    format!("baseline_files = [{list}]\n")
}

/// `files` as TOML strings, comma separated.
fn listing(files: &[String]) -> String {
    let quoted: Vec<String> = files.iter().map(|f| format!("{f:?}")).collect();
    quoted.join(", ")
}

/// [`VALID`] without its exclusion, `unit` declaring the part `list` and
/// at least `min` passed cases.
fn with_part(list: &str, min: u64) -> String {
    edit(
        &with_excluded(&part_key(list), None, 4),
        "min_passed = 100\n",
        &format!("min_passed = {min}\n"),
    )
}

/// A suite's key in a refusal.
const PART: &str = "tests.suite[0].baseline_files";

/// Whether a baseline of `text` with `cases` is green, exit 0; a suite
/// selection of `unit` says the same.
#[track_caller]
fn part_green(text: &str, cases: &[TestCase]) -> bool {
    let tests = accepted(text).tests;
    let out = || output("unit", ExitStatus::Code(0), Some(cases));
    let whole = baseline(&tests, vec![out()]).expect("a report");
    let one = crate::verdict::suite(&tests, "unit", out()).expect("a report");
    assert_eq!(whole, one);
    assert_eq!(whole.runs[0].cases, cases, "the report keeps every case");
    whole.green
}

#[test]
fn baseline_files_refuses_an_empty_list() {
    let detail = refused_at(&with_part("", 1), PART);
    assert!(detail.contains("0 entries"), "{detail}");
    // No list, and no list of strings.
    refused_at(
        &with_excluded("baseline_files = \"src/a.test.ts\"\n", None, 4),
        PART,
    );
    refused_at(&with_part("1", 1), &format!("{PART}[0]"));
}

/// The baseline's command ends with the listed files, after its literal
/// arguments, on either architecture; the single command is unchanged. A
/// brace in a file's name is no placeholder.
#[test]
fn a_part_of_one_file_is_appended() {
    let whole = accepted(&with_excluded("", None, 4)).tests;
    for (list, files) in [
        (r#""src/a.test.ts""#, vec!["src/a.test.ts"]),
        (
            r#""src/a.test.ts", "src/{junit}.test.ts", "src/{{x}}.test.ts""#,
            vec!["src/a.test.ts", "src/{junit}.test.ts", "src/{{x}}.test.ts"],
        ),
    ] {
        let part = accepted(&with_part(list, 1)).tests;
        for arch in Arch::ALL {
            let values = crate::template::Values {
                junit: Some(String::from("/tmp/junit.xml")),
                ..Default::default()
            };
            let args = |suite: &crate::config::Suite| -> Vec<String> {
                let argv = suite.baseline_on(arch);
                argv.args
                    .iter()
                    .map(|a| a.render(&values).expect("renders"))
                    .collect()
            };
            let mut wanted = args(&whole.suites[0]);
            wanted.extend(files.iter().map(|f| String::from(*f)));
            assert_eq!(args(&part.suites[0]), wanted);
        }
        assert_eq!(part.suites[0].single, whole.suites[0].single);
        assert_eq!(part.suites[0].baseline, whole.suites[0].baseline);
    }
}

#[test]
fn baseline_files_bounds_are_inclusive() {
    assert_eq!(MAX_BASELINE_FILES, 512);
    assert_eq!(MAX_BASELINE_FILES_BYTES, 65_536);
    let short = |n: usize| -> Vec<String> { (0..n).map(|k| format!("f{k:03}.test.ts")).collect() };
    let c = accepted(&with_part(&listing(&short(512)), 1));
    assert_eq!(c.tests.suites[0].baseline_files.len(), 512);
    let detail = refused_at(&with_part(&listing(&short(513)), 1), PART);
    assert!(detail.contains("513"), "{detail}");
    // 512 paths of 128 bytes are 65,536 bytes; one byte more is refused.
    let long = |last: usize| -> Vec<String> {
        (0..512)
            .map(|k| {
                let width = if k == 511 { last } else { 128 };
                let head = format!("f{k:03}");
                format!("{head}{}.test.ts", "x".repeat(width - head.len() - 8))
            })
            .collect()
    };
    let at = long(128);
    assert_eq!(at.iter().map(String::len).sum::<usize>(), 65_536);
    accepted(&with_part(&listing(&at), 1));
    let detail = refused_at(&with_part(&listing(&long(129)), 1), PART);
    assert!(
        detail.contains("65537") && detail.contains("65536"),
        "{detail}"
    );
}

/// Strictly ascending by bytes: a repeated entry and one out of order are
/// each refused at the entry.
#[test]
fn baseline_files_are_sorted_and_unique() {
    // Bytes, not a locale: `B` < `a`, `-` < `/`, and U+00E9 after `z`.
    accepted(&with_part(
        r#""B.test.ts", "a-b.test.ts", "a/b.test.ts", "z.test.ts", "é.test.ts""#,
        1,
    ));
    for (list, at, why) in [
        (r#""a.test.ts", "a.test.ts""#, 1, "twice"),
        (r#""b.test.ts", "a.test.ts""#, 1, "sorted"),
        (r#""a.test.ts", "B.test.ts""#, 1, "sorted"),
        (r#""a/b.test.ts", "a-b.test.ts""#, 1, "sorted"),
        (r#""a.test.ts", "b.test.ts", "a.test.ts""#, 2, "sorted"),
    ] {
        let detail = refused_at(&with_part(list, 1), &format!("{PART}[{at}]"));
        assert!(detail.contains(why), "{list}: {detail}");
    }
}

/// Only canonical relative paths load. `~/a` and `file:a` are plain names
/// under the workspace: they load, name no file that ran, and the baseline
/// is not green.
#[test]
fn baseline_files_path_forms() {
    for entry in [
        r#""./a.test.ts""#,
        r#""/workspace/a.test.ts""#,
        r#""a//b.test.ts""#,
        r#""../a.test.ts""#,
        r#""b/../a.test.ts""#,
        r#""a.test.ts/""#,
        r#""a\u0000.test.ts""#,
        r#""a\\b.test.ts""#,
        r#""""#,
        r#"" ""#,
    ] {
        refused_at(&with_part(entry, 1), &format!("{PART}[0]"));
    }
    let ran = [tc("a.test.ts", "adds", CaseOutcome::Passed)];
    assert!(part_green(&with_part(r#""a.test.ts""#, 1), &ran));
    for entry in ["~/a.test.ts", "file:a.test.ts"] {
        let text = with_part(&format!("{entry:?}"), 1);
        assert!(!part_green(&text, &ran), "{entry}");
        assert!(
            part_green(&text, &[tc(entry, "adds", CaseOutcome::Passed)]),
            "{entry}"
        );
    }
}

#[test]
fn a_listed_file_is_never_an_option() {
    for entry in ["--config=x.test.ts", "-a.test.ts", "-/a.test.ts"] {
        let detail = refused_at(&with_part(&format!("{entry:?}"), 1), &format!("{PART}[0]"));
        assert!(detail.contains("option"), "{entry}: {detail}");
    }
}

/// A look-alike in the suffix routes nowhere; one in the name is another
/// file, which did not run.
#[test]
fn look_alike_paths_never_shrink_the_part() {
    let text = edit(
        &with_part("\"src/a.integration\u{2011}spec.ts\"", 1),
        "\".test.ts\"",
        "\".integration-spec.ts\"",
    );
    let detail = refused_at(&text, &format!("{PART}[0]"));
    assert!(detail.contains("routes to no suite"), "{detail}");
    accepted(&text.replace('\u{2011}', "-"));

    let ran = [
        tc("src/a.test.ts", "adds", CaseOutcome::Passed),
        tc("src/b.test.ts", "adds", CaseOutcome::Passed),
    ];
    assert!(part_green(
        &with_part(r#""src/a.test.ts", "src/b.test.ts""#, 1),
        &ran
    ));
    let alike = with_part("\"src/a.test.ts\", \"src/b\u{200b}.test.ts\"", 1);
    assert!(!part_green(&alike, &ran));
    assert!(!part_green(&alike, &ran[..1]));
}

/// Only the suite a file routes to may list it, by the first suite with a
/// suffix the file ends with.
#[test]
fn a_listed_file_routes_to_its_suite() {
    let detail = refused_at(
        &with_excluded(
            &part_key(r#""src/a.test.ts", "src/x.timezone.test.ts""#),
            Some(""),
            4,
        ),
        "tests.suite[1].baseline_files[1]",
    );
    assert!(
        detail.contains("routes to the suite \"timezone\", not to \"unit\""),
        "{detail}"
    );
    let detail = refused_at(&with_part(r#""src/a.spec.ts""#, 1), &format!("{PART}[0]"));
    assert!(detail.contains("routes to no suite"), "{detail}");
    // Each suite its own part.
    let c = accepted(&with_excluded(
        &part_key(r#""src/a.test.ts""#),
        Some(&part_key(r#""src/x.timezone.test.ts""#)),
        4,
    ));
    let parts: Vec<&str> = c
        .tests
        .suites
        .iter()
        .flat_map(|s| s.baseline_files.iter().map(RelativePath::as_str))
        .collect();
    assert_eq!(parts, ["src/x.timezone.test.ts", "src/a.test.ts"]);
}

/// A suite with a part excludes nothing on any architecture: what does
/// not run is what the part does not name. Another suite may.
#[test]
fn a_part_excludes_nothing() {
    let part = part_key(r#""src/a.test.ts""#);
    for arch in ["amd64", "arm64"] {
        let excluded = excludes(arch, r#""src/x.test.ts""#);
        let detail = refused_at(&with_excluded(&(excluded.clone() + &part), None, 4), PART);
        assert!(detail.contains(&format!("exclude_{arch}")), "{detail}");
        let tz = excludes(arch, r#""src/x.timezone.test.ts""#);
        accepted(&with_excluded(&part, Some(&tz), 4));
    }
}

/// A fix may change a listed test, as it may change any test: the listed
/// files are not among the paths the fix must leave alone.
#[test]
fn listed_files_are_no_runner_paths() {
    let whole = runner_paths_of(&with_excluded("", None, 4));
    let part = runner_paths_of(&with_part(r#""src/a.test.ts", "src/b.test.ts""#, 1));
    assert_eq!(part, whole);
    assert!(!part.iter().any(|p| p.contains("src/a.test.ts")));
}

/// Two listed files, and what a green report of them holds.
const TWO: &str = r#""src/a.test.ts", "src/b.test.ts""#;

#[test]
fn a_foreign_file_is_not_the_part() {
    let text = with_part(TWO, 2);
    let good = [
        tc("src/a.test.ts", "one", CaseOutcome::Passed),
        tc("src/b.test.ts", "two", CaseOutcome::Passed),
    ];
    assert!(part_green(&text, &good));
    // A runner takes a path as a substring: `x/src/a.test.ts` matches
    // `src/a.test.ts`. A skipped case of another file says it was read
    // too, and a case that names no file cannot show whose it is.
    for file in ["src/c.test.ts", "x/src/a.test.ts", "", "SRC/A.test.ts"] {
        for outcome in [CaseOutcome::Passed, CaseOutcome::Skipped] {
            let mut cases = good.to_vec();
            cases.push(tc(file, "three", outcome));
            assert!(!part_green(&text, &cases), "{file:?} {outcome:?}");
        }
    }
    // Without the part the same report is green.
    let mut cases = good.to_vec();
    cases.push(tc("src/c.test.ts", "three", CaseOutcome::Passed));
    let whole = edit(&text, &part_key(TWO), "");
    assert!(part_green(&whole, &cases));
}

#[test]
fn a_listed_file_without_a_pass_is_not_green() {
    let text = with_part(TWO, 2);
    let a = [
        tc("src/a.test.ts", "one", CaseOutcome::Passed),
        tc("src/a.test.ts", "two", CaseOutcome::Passed),
    ];
    let with = |more: &[TestCase]| [&a[..], more].concat();
    let skipped = tc("src/b.test.ts", "three", CaseOutcome::Skipped);
    let passed = tc("src/b.test.ts", "four", CaseOutcome::Passed);
    let failed = tc("src/b.test.ts", "five", CaseOutcome::Failed);
    assert!(!part_green(&text, &a), "no case");
    assert!(!part_green(&text, &with(std::slice::from_ref(&skipped))));
    assert!(!part_green(&text, &with(&[passed.clone(), failed])));
    // A skipped case beside a passed one is fine, as in a whole suite.
    assert!(part_green(&text, &with(&[skipped, passed])));
}

#[test]
fn the_part_keeps_min_passed_inclusive() {
    let cases = |n: usize| -> Vec<TestCase> {
        (0..n)
            .map(|k| {
                let file = ["src/a.test.ts", "src/b.test.ts"][usize::from(k >= n / 2)];
                tc(file, &format!("case {k}"), CaseOutcome::Passed)
            })
            .collect()
    };
    let text = with_part(TWO, 5);
    assert!(part_green(&text, &cases(5)));
    assert!(!part_green(&text, &cases(4)));
    // An exit other than 0 is never green, whatever the part says.
    let tests = accepted(&text).tests;
    let out = output("unit", ExitStatus::Code(7), Some(&cases(5)));
    assert!(!baseline(&tests, vec![out]).expect("a report").green);
}

// ------------------------------------------------- scratch folders (#299)

/// [`VALID`] with the unit suite's environment given `home` as `HOME`
/// and `tmpdir` as `TMPDIR` where they are `Some`, and a lint before
/// setup whose environment has `check_home` as `HOME`.
fn scratch_config(home: Option<&str>, tmpdir: Option<&str>, check_home: Option<&str>) -> String {
    let quoted = |name: &str, value: Option<&str>| {
        value.map_or(String::new(), |v| format!(", {name} = {v:?}"))
    };
    let mut text = valid_with(
        r#"environment = { TZ = "UTC", DATABASE_URL = "{database_url}" }"#,
        &format!(
            r#"environment = {{ TZ = "UTC", DATABASE_URL = "{{database_url}}"{}{} }}"#,
            quoted("HOME", home),
            quoted("TMPDIR", tmpdir)
        ),
    );
    if let Some(check_home) = check_home {
        text.push_str(&format!(
            "\n\n[checks.lint]\nrun = [\"/workspace/node_modules/.bin/biome\", \"lint\"]\n\
             failure_exit = 1\nafter_setup = false\nwall_ms = 30000\noutput_bytes = 16384\n\
             environment = {{ HOME = {check_home:?}, XDG_CACHE_HOME = \"/tmp/xdg\" }}\n\
             config_paths = [\"biome.json\"]\n"
        ));
    }
    text
}

/// The folders the scratch reset makes for `text` (ADR-086, D2).
#[track_caller]
fn scratch_folders_of(text: &str) -> Vec<String> {
    crate::config::scratch_folders(&accepted(text))
}

#[test]
fn scratch_folders_take_literal_home_and_tmpdir() {
    assert_eq!(
        scratch_folders_of(&scratch_config(
            Some("/tmp/home"),
            Some("/dev/shm/t"),
            Some("/tmp/home ")
        )),
        ["/dev/shm/t", "/tmp/home", "/tmp/home "],
        "a trailing blank is part of the name; XDG_CACHE_HOME is not taken"
    );
    assert_eq!(
        scratch_folders_of(&scratch_config(None, Some("/tmp/a/b/c"), None)),
        ["/tmp/a/b/c"]
    );
    assert!(scratch_folders_of(VALID).is_empty(), "no HOME, no TMPDIR");
}

#[test]
fn scratch_folders_add_the_report_parent() {
    let nested = valid_with(
        r#"junit = "/tmp/junit.xml""#,
        r#"junit = "/tmp/r/junit.xml""#,
    );
    assert_eq!(scratch_folders_of(&nested), ["/tmp/r"]);
    let deeper = valid_with(
        r#"junit = "/tmp/junit.xml""#,
        r#"junit = "/tmp/r/s/junit.xml""#,
    );
    assert_eq!(scratch_folders_of(&deeper), ["/tmp/r/s"]);
    assert!(
        scratch_folders_of(VALID).is_empty(),
        "/tmp/junit.xml needs no folder"
    );
}

#[test]
fn scratch_folders_skip_the_roots_and_lookalikes() {
    for home in [
        "/tmp",
        "/tmp/",
        "/dev/shm",
        "/dev/shm/",
        "/tmpx/home",
        "/dev/shmx/home",
        "/var/tmp/home",
        "/dev/home",
        "/home",
    ] {
        assert!(
            scratch_folders_of(&scratch_config(Some(home), Some(home), Some(home))).is_empty(),
            "{home:?}"
        );
    }
}

#[test]
fn scratch_folders_skip_templates_and_dot_segments() {
    for home in [
        "/tmp/./home",
        "/tmp/../etc",
        "/tmp/home/..",
        "/tmp/home/",
        "/tmp//home",
        "//tmp/home",
        "tmp/home",
        "~/x",
        "",
        "/tmp/{database_url}",
        "{database_url}",
        "\u{ff0f}tmp/home",
        "/tmp\u{2215}home",
    ] {
        assert!(
            scratch_folders_of(&scratch_config(Some(home), Some(home), None)).is_empty(),
            "{home:?}"
        );
    }
}

#[test]
fn scratch_folders_are_sorted_and_unique() {
    let text = edit(
        &scratch_config(Some("/tmp/home"), Some("/tmp/home"), Some("/tmp/a")),
        "[[tests.suite]]",
        &format!(
            "{}[[tests.suite]]",
            TIMEZONE_SUITE.replacen(
                r#"environment = { TZ = "America/Los_Angeles" }"#,
                r#"environment = { TZ = "America/Los_Angeles", HOME = "/tmp/home" }"#,
                1
            )
        ),
    );
    assert_eq!(scratch_folders_of(&text), ["/tmp/a", "/tmp/home"]);
}

// ------------------------------------- the declared server (#330, ADR-097)

/// [`VALID`] with its server declared as `server` (the inline table's
/// body) and `[data] environment` as `data_env` (the inline table's
/// body).
fn with_server(server: &str, data_env: &str) -> String {
    let text = declared(VALID);
    let text = edit(
        &text,
        VALID_DECLARED,
        &format!("postgresql = {{ {server} }}\n"),
    );
    edit(
        &text,
        "environment = { PGUSER = \"postgres\" }",
        &format!("environment = {{ {data_env} }}"),
    )
}

/// The server's form of [`VALID_DECLARED`].
const BIN: &str = "bin = \"/usr/lib/postgresql/17/bin\"";

#[test]
fn declared_server_loads() {
    use crate::config::{PostgresServer, ServerAuth, ServiceRun};
    let c = accepted(&declared(VALID));
    assert_eq!(
        c.services[0].run,
        ServiceRun::Postgresql(PostgresServer {
            bin: String::from("/usr/lib/postgresql/17/bin"),
            max_wal_size: Some(String::from("128MB")),
            auth: ServerAuth::Trust,
        })
    );
    assert_eq!(c.services[0].health_ms, 60_000);
    assert!(matches!(c.services[0].run, ServiceRun::Postgresql(_)));
    // VALID's own service keeps its commands.
    assert!(matches!(
        accepted(VALID).services[0].run,
        ServiceRun::Command { .. }
    ));
}

/// A declared server takes no `start`, `health` or `environment`: the
/// runner starts and checks it (ADR-097, D1).
#[test]
fn declared_server_takes_no_command_keys() {
    for key in [
        "start = [\"/bin/true\"]\n",
        "health = [\"/bin/true\"]\n",
        "environment = { PGDATA = \"/tmp/x\" }\n",
        "environment = {}\n",
    ] {
        let text = edit(
            &declared(VALID),
            VALID_DECLARED,
            &format!("{VALID_DECLARED}{key}"),
        );
        let detail = refused_at(&text, "service[0]: a declared server takes no ");
        assert!(detail.contains("ADR-097, D1"), "{detail}");
    }
}

/// Without `postgresql`, `start` and `health` are required as before.
#[test]
fn service_needs_command_or_server() {
    let start = "start = [\"/bin/sh\", \"-c\", \"initdb -D /tmp/pg && exec postgres -D /tmp/pg -k /tmp\"]\n";
    let health = "health = [\"/usr/bin/pg_isready\", \"-h\", \"127.0.0.1\"]\n";
    refused_at(&valid_with(start, ""), "service[0].start: missing");
    refused_at(&valid_with(health, ""), "service[0].health: missing");
    refused_at(&valid_with(VALID_COMMANDS, ""), "service[0].start: missing");
}

/// Keys outside `bin`, `max_wal_size` and `auth`, a missing `bin` and a
/// `postgresql` that is no table are refused at the server.
#[test]
fn declared_server_unknown_keys_are_refused() {
    for (server, at) in [
        (format!("{BIN}, port = 5433"), "service[0].postgresql.port"),
        (
            format!("{BIN}, options = \"-c x=y\""),
            "service[0].postgresql.options",
        ),
        (
            format!("{BIN}, BIN = \"/usr/x\""),
            "service[0].postgresql.BIN",
        ),
        (
            String::from("max_wal_size = \"1GB\""),
            "service[0].postgresql.bin: missing",
        ),
    ] {
        refused_at(&with_server(&server, "PGUSER = \"postgres\""), at);
    }
    let text = edit(
        &declared(VALID),
        VALID_DECLARED,
        "postgresql = \"/usr/lib/postgresql/17/bin\"\n",
    );
    refused_at(&text, "service[0].postgresql");
}

/// The inline table and the sub-table `[service.postgresql]` load to the
/// same service.
#[test]
fn declared_server_table_forms_agree() {
    let inline = accepted(&declared(VALID));
    let table = edit(
        &declared(VALID),
        &format!("{VALID_DECLARED}health_ms = 60000\n"),
        "health_ms = 60000\n\n[service.postgresql]\nbin = \"/usr/lib/postgresql/17/bin\"\n\
         max_wal_size = \"128MB\"\n",
    );
    assert_eq!(accepted(&table).services, inline.services);
}

/// `bin` is an absolute, canonical directory strictly beneath `/usr/` or
/// `/opt/` of the components' grammar, at most 4,084 bytes.
#[test]
fn declared_server_bin_forms() {
    use crate::config::{MAX_SERVER_BIN_BYTES, ServiceRun};
    let longest = format!("/usr/{}", "a".repeat(MAX_SERVER_BIN_BYTES - 5));
    assert_eq!(longest.len(), MAX_SERVER_BIN_BYTES);
    for good in [
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/15/bin",
        "/usr/local/bin",
        "/opt/pg/bin",
        "/opt/pg",
        "/usr/x",
        "/usr/a+b/c-d_e.f/..x/x..",
        longest.as_str(),
    ] {
        let c = accepted(&with_server(
            &format!("bin = \"{good}\""),
            "PGUSER = \"postgres\"",
        ));
        assert!(
            matches!(&c.services[0].run, ServiceRun::Postgresql(s) if s.bin == good),
            "{good}"
        );
    }
    let over = format!("{longest}a");
    for bad in [
        "",
        "/",
        "/usr",
        "/usr/",
        "/opt/",
        "usr/lib",
        "/bin",
        "/etc/postgresql",
        "/tmp/pg",
        "/tmp/x",
        "/dev/shm/x",
        "/proc/self/cwd",
        "~/pg",
        "/workspace/bin",
        "/usr//lib",
        "/usr/./lib",
        "/usr/../etc",
        "/usr/lib/.",
        "/usr/lib/..",
        "/usr/lib/",
        "/usr/lib pg",
        "/usr/lib/$x",
        "/usr/lib/`x`",
        "/usr/lib;x",
        "/usr/lib\\nx",
        "/usr/l\u{131}b",
        "/usr/lib/p\u{43e}stgresql",
        "/usr/lib/\u{200b}pg",
        "/USR/lib",
        "/usr/{seed_url}",
        over.as_str(),
    ] {
        let detail = refused_at(
            &with_server(&format!("bin = \"{bad}\""), "PGUSER = \"postgres\""),
            "service[0].postgresql.bin",
        );
        assert!(
            detail.contains("ADR-097, D1") || bad.contains('{'),
            "{bad}: {detail}"
        );
    }
    refused_at(
        &with_server("bin = 17", "PGUSER = \"postgres\""),
        "service[0].postgresql.bin",
    );
}

/// `max_wal_size` is `[1-9][0-9]{0,9}` then `MB` or `GB`, or absent.
#[test]
fn declared_server_max_wal_size_forms() {
    use crate::config::ServiceRun;
    for (good, want) in [
        (Some("1MB"), Some("1MB")),
        (Some("128MB"), Some("128MB")),
        (Some("1GB"), Some("1GB")),
        (Some("2147483647MB"), Some("2147483647MB")),
        (Some("9999999999GB"), Some("9999999999GB")),
        (None, None),
    ] {
        let server = match good {
            Some(v) => format!("{BIN}, max_wal_size = \"{v}\""),
            None => String::from(BIN),
        };
        let c = accepted(&with_server(&server, "PGUSER = \"postgres\""));
        assert!(
            matches!(&c.services[0].run, ServiceRun::Postgresql(s) if s.max_wal_size.as_deref() == want),
            "{good:?}"
        );
    }
    for bad in [
        "\"0MB\"",
        "\"01MB\"",
        "\"128mb\"",
        "\"128 MB\"",
        "\"128\"",
        "\"MB\"",
        "\"128kB\"",
        "\"128TB\"",
        "\"12345678901MB\"",
        "\"-1MB\"",
        "\"+1MB\"",
        "\"1.5GB\"",
        "\"1e3MB\"",
        "\"1TB\"",
        "\"128MB -c x=y\"",
        "\"\"",
        "128",
    ] {
        refused_at(
            &with_server(
                &format!("{BIN}, max_wal_size = {bad}"),
                "PGUSER = \"postgres\"",
            ),
            "service[0].postgresql.max_wal_size",
        );
    }
}

/// `auth` is `trust`, the default, or `scram-sha-256`; with the latter
/// `[data] environment` holds a literal, non-empty `PGPASSWORD` of visible
/// ASCII.
#[test]
fn declared_server_auth_forms() {
    use crate::config::{ServerAuth, ServiceRun};
    let auth_of = |c: &Config| match &c.services[0].run {
        ServiceRun::Postgresql(s) => s.auth,
        ServiceRun::Command { .. } => panic!("not declared"),
    };
    let user = "PGUSER = \"postgres\"";
    assert_eq!(
        auth_of(&accepted(&with_server(BIN, user))),
        ServerAuth::Trust
    );
    assert_eq!(
        auth_of(&accepted(&with_server(
            &format!("{BIN}, auth = \"trust\""),
            user
        ))),
        ServerAuth::Trust
    );
    let scram = format!("{BIN}, auth = \"scram-sha-256\"");
    let long = "x".repeat(1000);
    for password in ["pw", "p@ss-W0rd!~", long.as_str()] {
        let c = accepted(&with_server(
            &scram,
            &format!("{user}, PGPASSWORD = \"{password}\""),
        ));
        assert_eq!(auth_of(&c), ServerAuth::ScramSha256);
    }
    for bad in [
        "md5",
        "Trust",
        "SCRAM-SHA-256",
        "password",
        "",
        "peer",
        "scram-sha-256 ",
    ] {
        refused_at(
            &with_server(&format!("{BIN}, auth = \"{bad}\""), user),
            "service[0].postgresql.auth",
        );
    }
    for env in [
        String::from(user),
        format!("{user}, PGPASSWORD = \"\""),
        format!("{user}, PGPASSWORD = \"a b\""),
        format!("{user}, PGPASSWORD = \"a\\tb\""),
        format!("{user}, PGPASSWORD = \"a\\nb\""),
        format!("{user}, PGPASSWORD = \"p\u{e9}\""),
        format!("{user}, PGPASSWORD = \"{{seed_url}}\""),
    ] {
        match load_str(&with_server(&scram, &env)) {
            Err(ReplicaError::Config { detail }) => assert!(
                detail.starts_with("data.environment.PGPASSWORD"),
                "{env}: {detail}"
            ),
            other => panic!("{env}: {other:?}"),
        }
    }
    // With trust the password is not read.
    accepted(&with_server(BIN, &format!("{user}, PGPASSWORD = \"\"")));
}

/// The data role is a literal `PGUSER` the server keeps whole and the lock
/// does not reserve (ADR-097, D1).
#[test]
fn declared_server_role_forms() {
    let longest = "r".repeat(63);
    for good in ["postgres", "_a", "a1", "app_user", longest.as_str()] {
        accepted(&with_server(BIN, &format!("PGUSER = \"{good}\"")));
    }
    for bad in [
        String::new(),
        String::from("1a"),
        String::from("Postgres"),
        String::from("a-b"),
        String::from("a b"),
        String::from("p\u{43e}stgres"),
        "r".repeat(64),
        String::from(crate::server_lock::LOCK_ROLE),
        String::from(crate::server_lock::RETIRED_SUPERUSER),
        String::from("{seed_url}"),
    ] {
        match load_str(&with_server(BIN, &format!("PGUSER = \"{bad}\""))) {
            Err(ReplicaError::Config { detail }) => assert!(
                detail.starts_with("data.environment.PGUSER"),
                "{bad}: {detail}"
            ),
            other => panic!("{bad}: {other:?}"),
        }
    }
    refused_at(&with_server(BIN, ""), "data.environment.PGUSER");
    refused_at(
        &with_server(BIN, "PGHOST = \"127.0.0.1\""),
        "data.environment.PGUSER",
    );
}

/// A declared server is the database of `[data]`: in its container, at
/// most one, and never without `[data]` (ADR-097, D1).
#[test]
fn declared_server_belongs_to_data() {
    let text = declared(VALID);
    let no_data = edit(
        &text,
        &text[text.find("[data]").expect("data")..text.find("[tests]").expect("tests")],
        "",
    )
    .replacen(", DATABASE_URL = \"{database_url}\"", "", 1);
    refused_at(
        &no_data,
        "service[0].postgresql: a declared server is the database of [data]",
    );
    let elsewhere = edit(
        &text,
        "[data]\ncontainer = \"db\"",
        "[data]\ncontainer = \"app\"",
    );
    refused_at(
        &elsewhere,
        "service[0].postgresql: a declared server runs in [data] container \"app\"",
    );
    let second = edit(
        &text,
        "\n[prepare]\n",
        &format!(
            "\n[[service]]\nname = \"second\"\ncontainer = \"db\"\n{VALID_DECLARED}health_ms = 1000\n\n[prepare]\n"
        ),
    );
    refused_at(&second, "service[1].postgresql: a second declared server");
    // A free-form service next to the declared one loads.
    let beside = edit(
        &text,
        "\n[prepare]\n",
        "\n[[service]]\nname = \"cache\"\ncontainer = \"app\"\nstart = [\"/bin/sleep\", \"1000\"]\n\
         health = [\"/bin/true\"]\nhealth_ms = 1000\n\n[prepare]\n",
    );
    assert_eq!(accepted(&beside).services.len(), 2);
}

/// An agent's configuration declares its server: a service with its own
/// commands is refused at its `start`, the same bytes load as the
/// operator's (ADR-097, D4).
#[test]
fn agent_declares_its_server() {
    let policy = valid_policy();
    assert!(load(&agent(&agent_valid()), &policy).is_ok());
    let free = valid_with(EXCLUSION, "");
    let detail = agent_refused_at(&free, &policy, "service[0].start");
    assert!(detail.contains("ADR-097, D4"), "{detail}");
    assert!(load(&operator(&free), &policy).is_ok());
    // Also next to a declared server.
    let beside = edit(
        &agent_valid(),
        "\n[prepare]\n",
        "\n[[service]]\nname = \"cache\"\ncontainer = \"app\"\nstart = [\"/bin/sleep\", \"1000\"]\n\
         health = [\"/bin/true\"]\nhealth_ms = 1000\n\n[prepare]\n",
    );
    agent_refused_at(&beside, &policy, "service[1].start");
    assert!(load(&operator(&beside), &policy).is_ok());
}

/// An agent's `[data] environment` sets only `PGHOST`, `PGPORT`,
/// `PGUSER` and `PGPASSWORD` (ADR-097, D4).
#[test]
fn agent_data_environment_keys() {
    let policy = valid_policy();
    let from = "environment = { PGUSER = \"postgres\" }";
    let all = edit(
        &agent_valid(),
        from,
        "environment = { PGHOST = \"127.0.0.1\", PGPORT = \"5432\", PGUSER = \"postgres\", \
         PGPASSWORD = \"pw\" }",
    );
    assert!(load(&agent(&all), &policy).is_ok());
    for key in [
        "PGOPTIONS",
        "PGDATA",
        "LD_PRELOAD",
        "PATH",
        "PGSSLMODE",
        "pghost",
        "pguser",
    ] {
        let text = edit(
            &agent_valid(),
            from,
            &format!("environment = {{ PGUSER = \"postgres\", {key} = \"x\" }}"),
        );
        let detail = agent_refused_at(&text, &policy, &format!("data.environment.{key}"));
        assert!(detail.contains("ADR-097, D4"), "{detail}");
        assert!(load(&operator(&text), &policy).is_ok(), "{key}");
    }
    // A key with a blank is no variable name for either origin.
    let blank = edit(
        &agent_valid(),
        from,
        "environment = { PGUSER = \"postgres\", \"PGUSER \" = \"x\" }",
    );
    agent_refused_at(&blank, &policy, "data.environment.");
    assert!(load(&operator(&blank), &policy).is_err());
}

/// An agent's declared server waits at most the command bound:
/// `health_ms` equal to `max_command.wall_ms` loads, one more is refused
/// (ADR-072 D2, inclusive).
#[test]
fn agent_declared_server_health_ms_bound() {
    let policy = valid_policy();
    let wall = valid_max_command().wall_ms;
    let at = edit(
        &agent_valid(),
        "health_ms = 60000",
        &format!("health_ms = {wall}"),
    );
    assert!(load(&agent(&at), &policy).is_ok());
    let over = edit(
        &agent_valid(),
        "health_ms = 60000",
        &format!("health_ms = {}", wall + 1),
    );
    agent_refused_at(&over, &policy, "service[0].health_ms");
}

/// An agent's configuration runs no setup or data step in `[data]
/// container` (ADR-097, D4).
#[test]
fn agent_steps_in_the_data_container() {
    let policy = valid_policy();
    for (from, at) in [
        ("container = \"app\"\nrun = [\"/bin/cp\"", "setup.step[0]"),
        (
            "container = \"app\"\nrun = [\"/workspace/node_modules/.bin/migrate\"",
            "data.step[0]",
        ),
    ] {
        let text = edit(&agent_valid(), from, &from.replacen("\"app\"", "\"db\"", 1));
        let detail = agent_refused_at(&text, &policy, at);
        assert!(detail.contains("ADR-097, D4"), "{detail}");
        assert!(load(&operator(&text), &policy).is_ok(), "{at}");
    }
}

// ----------------------- the multixact member bound (#357, ADR-103)

/// `text` with `[limits.run]`'s `tmp_bytes` at `tmp` and its
/// `memory_bytes` at `memory`. [`VALID`]'s run pod has two containers,
/// so the memory must hold `1 GiB + 2 x (tmp + 64 MiB)` for the bound,
/// not `PodLimits::check`, to be what decides.
fn with_run_tmp(text: &str, tmp: u64, memory: u64) -> String {
    let text = edit(
        text,
        "memory_bytes = 8589934592",
        &format!("memory_bytes = {memory}"),
    );
    edit(
        &text,
        "tmp_bytes = 1073741824",
        &format!("tmp_bytes = {tmp}"),
    )
}

/// A memory that holds [`VALID`]'s run pod at any `tmp_bytes` this
/// section tries short of the format's cap: 64 GiB.
const ROOMY: u64 = 68_719_476_736;

/// The derivation of ADR-103, from the constants of PostgreSQL 15.20,
/// 17.12 and 18: the least `/tmp` that can hold enough multixact member
/// files to force an anti-wraparound worker, and the bound below it.
/// PostgreSQL 19 has no member-space trigger (ADR-103, Context).
#[test]
fn member_space_bound_derivation() {
    use crate::config::MAX_SERVER_TMP_BYTES;
    const BLCKSZ: u64 = 8192;
    const XID_BYTES: u64 = 4; // sizeof(TransactionId)
    const FLAG_BYTES_PER_GROUP: u64 = 4; // MULTIXACT_FLAGBYTES_PER_GROUP
    const MEMBERS_PER_GROUP: u64 = FLAG_BYTES_PER_GROUP; // one flag byte each
    const GROUP_BYTES: u64 = XID_BYTES * MEMBERS_PER_GROUP + FLAG_BYTES_PER_GROUP;
    const MAX_OFFSET: u64 = 0xFFFF_FFFF; // MaxMultiXactOffset
    const BUFFERS_15: u64 = 16; // NUM_MULTIXACTMEMBER_BUFFERS
    const BUFFERS_17: u64 = 32; // multixact_member_buffers' default, 17 and 18
    assert_eq!(GROUP_BYTES, 20);
    let members_per_page = BLCKSZ / GROUP_BYTES * MEMBERS_PER_GROUP;
    assert_eq!(members_per_page, 1_636);
    // The worker is forced once the live span is above the threshold,
    // so at its least the span is one more.
    let threshold = MAX_OFFSET / 2; // MULTIXACT_MEMBER_SAFE_THRESHOLD
    assert_eq!(threshold, 2_147_483_647);
    let pages = (threshold + 1).div_ceil(members_per_page);
    assert_eq!(pages, 1_312_643);
    assert_eq!(pages * BLCKSZ, 10_753_171_456);
    // Pages still in the server's buffers need no file.
    let slack = BUFFERS_15.max(BUFFERS_17) * BLCKSZ;
    assert_eq!(slack, 262_144);
    let least_tmp = pages * BLCKSZ - slack;
    assert_eq!(least_tmp, 10_752_909_312);
    assert_eq!(MAX_SERVER_TMP_BYTES, 9 * 1024 * 1024 * 1024);
    assert!(MAX_SERVER_TMP_BYTES < least_tmp);
    assert_eq!(least_tmp - MAX_SERVER_TMP_BYTES, 1_089_232_896);
    // 10 GiB, the bound first planned, would keep only 15,491,072 bytes
    // (0.14 %) of margin (ADR-103, D2).
    assert_eq!(least_tmp - 10 * 1024 * 1024 * 1024, 15_491_072);
}

/// A declared server with the run pod's `/tmp` exactly at the bound
/// loads: the bound is inclusive.
#[test]
fn declared_server_tmp_at_bound_loads() {
    use crate::config::MAX_SERVER_TMP_BYTES;
    let text = with_run_tmp(&declared(VALID), MAX_SERVER_TMP_BYTES, ROOMY);
    assert_eq!(accepted(&text).run_limits.tmp_bytes, MAX_SERVER_TMP_BYTES);
}

/// One byte over the bound is `Config` at `limits.run.tmp_bytes`, and
/// the text names the value, the bound and the ADR; the same for the
/// largest `tmp_bytes` the memory check lets through.
#[test]
fn declared_server_tmp_over_bound_refused() {
    use crate::config::MAX_SERVER_TMP_BYTES;
    let over = MAX_SERVER_TMP_BYTES + 1;
    let detail = refused_at(
        &with_run_tmp(&declared(VALID), over, ROOMY),
        "limits.run.tmp_bytes: ",
    );
    for part in [
        &over.to_string(),
        &MAX_SERVER_TMP_BYTES.to_string(),
        "/tmp",
        "ADR-103",
    ] {
        assert!(detail.contains(part), "{part:?} in {detail}");
    }
    // The two containers share the one value: the largest that still
    // fits a memory at the format's cap.
    let cap = u64::try_from(i64::MAX).expect("fits");
    let largest = (cap - 1_073_741_824) / 2 - 67_108_864;
    refused_at(
        &with_run_tmp(&declared(VALID), largest, cap),
        "limits.run.tmp_bytes: ",
    );
}

/// The format's cap with a memory at the cap is refused, by the memory
/// check, and nothing overflows.
#[test]
fn declared_server_tmp_i64_max_refused() {
    let cap = u64::try_from(i64::MAX).expect("fits");
    refused_at(&with_run_tmp(&declared(VALID), cap, cap), "limits.run");
}

/// Over the bound with too little memory: the memory check refuses
/// first, at `limits.run`, as without a server.
#[test]
fn declared_server_tmp_over_bound_without_memory_refused() {
    use crate::config::MAX_SERVER_TMP_BYTES;
    let text = with_run_tmp(&declared(VALID), MAX_SERVER_TMP_BYTES + 1, 8_589_934_592);
    let detail = refused_at(&text, "limits.run: ");
    assert!(!detail.contains("ADR-103"), "{detail}");
}

/// Small values load: 1 byte and the shipped 1 GiB.
#[test]
fn declared_server_tmp_small_loads() {
    for tmp in [1, 1_073_741_824] {
        let text = with_run_tmp(&declared(VALID), tmp, 8_589_934_592);
        assert_eq!(accepted(&text).run_limits.tmp_bytes, tmp);
    }
}

/// The prepare pod starts no service, so its `/tmp` is not bounded:
/// Cal.diy's 5 GiB and 20 GiB load next to a declared server.
#[test]
fn declared_server_prepare_tmp_not_bounded() {
    for tmp in [5_368_709_120_u64, 21_474_836_480] {
        let text = edit(
            &declared(VALID),
            "memory_bytes = 10737418240",
            &format!("memory_bytes = {ROOMY}"),
        );
        let text = edit(
            &text,
            "tmp_bytes = 2147483648",
            &format!("tmp_bytes = {tmp}"),
        );
        assert_eq!(accepted(&text).prepare_limits.tmp_bytes, tmp);
    }
}

/// Without a declared server the run pod's `/tmp` is not bounded: a
/// free-form service (refused in locked pods by ADR-097 D3) and no
/// service at all.
#[test]
fn no_declared_server_tmp_unbounded() {
    let tmp = 21_474_836_480;
    assert!(matches!(
        accepted(&with_run_tmp(VALID, tmp, ROOMY)).services[0].run,
        crate::config::ServiceRun::Command { .. }
    ));
    let start = VALID.find("[[service]]").expect("the service");
    let end = start + VALID[start..].find("[prepare]").expect("[prepare]");
    let none = format!("{}{}", &VALID[..start], &VALID[end..]);
    assert!(
        accepted(&with_run_tmp(&none, tmp, ROOMY))
            .services
            .is_empty()
    );
}

/// An agent's configuration meets the bound too, ahead of the
/// operator's `max_pod`; under a policy that allows any pod the bound
/// alone refuses it.
#[test]
fn agent_declared_server_tmp_over_bound_refused() {
    use crate::config::MAX_SERVER_TMP_BYTES;
    let over = with_run_tmp(&agent_valid(), MAX_SERVER_TMP_BYTES + 1, ROOMY);
    let detail = agent_refused_at(&over, &valid_policy(), "limits.run.tmp_bytes: ");
    assert!(detail.contains("ADR-103"), "{detail}");
    let cap = u64::try_from(i64::MAX).expect("fits");
    let wide = LoadPolicy::new(
        &["registry.npmjs.org:443"],
        &valid_images(),
        PodLimits {
            memory_bytes: cap,
            processes: u32::MAX,
            cpu_millis: u32::MAX,
            workspace_bytes: cap,
            workspace_inodes: cap,
            tmp_bytes: cap,
            shm_bytes: cap,
        },
        valid_max_command(),
    )
    .expect("a valid policy");
    let detail = agent_refused_at(&over, &wide, "limits.run.tmp_bytes: ");
    assert!(detail.contains("ADR-103"), "{detail}");
    let at = with_run_tmp(&agent_valid(), MAX_SERVER_TMP_BYTES, ROOMY);
    assert!(load(&agent(&at), &wide).is_ok());
}

/// Every shipped replica loads, and every one with a declared server
/// keeps its run pods' `/tmp` within the bound (Cal.diy and Documenso
/// at 1 GiB; Twenty declares none).
#[test]
fn shipped_declared_servers_within_the_bound() {
    use crate::config::{MAX_SERVER_TMP_BYTES, ServiceRun};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas");
    let mut declared = Vec::new();
    for name in ["cal-diy.toml", "documenso.toml", "twenty.toml"] {
        let c = accepted(&std::fs::read_to_string(dir.join(name)).expect("a shipped replica"));
        if c.services
            .iter()
            .any(|s| matches!(s.run, ServiceRun::Postgresql(_)))
        {
            assert!(
                c.run_limits.tmp_bytes <= MAX_SERVER_TMP_BYTES,
                "{name}: {}",
                c.run_limits.tmp_bytes
            );
            assert_eq!(c.run_limits.tmp_bytes, 1_073_741_824, "{name}");
            declared.push(name);
        }
    }
    assert_eq!(declared, ["cal-diy.toml", "documenso.toml"]);
}

// ------------------------------------------------ [agent] (ADR-098, D4)

/// [`VALID`] with `[agent] environment` set to `table`.
fn with_agent(table: &str) -> String {
    format!("{VALID}\n\n[agent]\nenvironment = {table}\n")
}

/// No name the agent's adapter owns passes `[agent] environment`, in any
/// ASCII case, and no name with its prefixes, nor a runner variable; a
/// workload variable and `PATH` pass.
#[test]
fn agent_environment_refuses_owned_names() {
    for name in [
        "Https_Proxy",
        "npm_config_proxy",
        "anthropic_api_key",
        "ANTHROPIC_BASE_URL",
        "CLAUDE_X",
        "claude_code_oauth_token",
        "home",
        "TMPDIR",
        "BASH_VERSINFO",
        "bash_versinfo",
        "POSIXLY_CORRECT",
        "SHLVL",
        "_",
        "DISABLE_COMPACT",
    ] {
        let detail = refused_at(
            &with_agent(&format!("{{ {name} = \"x\" }}")),
            "agent.environment.",
        );
        assert!(
            detail.contains("ADR-098") || detail.contains("proxy variables"),
            "{name}: {detail}"
        );
    }
    for name in crate::config::AGENT_OWNED_NAMES {
        refused_at(
            &with_agent(&format!("{{ {name} = \"x\" }}")),
            "agent.environment.",
        );
        let lower = name.to_ascii_lowercase();
        refused_at(
            &with_agent(&format!("{{ {lower} = \"x\" }}")),
            "agent.environment.",
        );
    }
    let c = accepted(&with_agent(
        r#"{ NODE_ENV = "test", PATH = "/usr/local/bin:/usr/bin:/bin", TZ = "UTC", CLAUDEX = "1" }"#,
    ));
    let names: Vec<&str> = c
        .agent
        .environment
        .0
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, ["NODE_ENV", "PATH", "TZ", "CLAUDEX"]);
}

/// The list holds each name once, sorted, in upper case, without `PATH`.
#[test]
fn agent_owned_names_are_sorted_upper_case() {
    let names = crate::config::AGENT_OWNED_NAMES;
    assert!(names.windows(2).all(|w| w[0] < w[1]));
    assert!(names.iter().all(|n| n.to_ascii_uppercase() == *n));
    assert!(!names.contains(&"PATH"));
    assert_eq!(
        crate::config::AGENT_OWNED_PREFIXES,
        ["ANTHROPIC_", "CLAUDE_"]
    );
}

/// `[agent]` is optional and empty by default; an empty table loads to
/// the same configuration as none, and any other key is refused.
#[test]
fn agent_environment_is_optional() {
    let none = accepted(VALID);
    assert!(none.agent.environment.0.is_empty());
    assert_eq!(accepted(&with_agent("{}")), none);
    // The canonical writer leaves an empty table out, as it loaded.
    for text in [VALID.to_owned(), with_agent("{}")] {
        let rendered = crate::render::render(&accepted(&text));
        assert!(!rendered.contains("[agent]"), "{rendered}");
        assert_eq!(accepted(&rendered), none);
    }
    let rendered = crate::render::render(&accepted(&with_agent(r#"{ TZ = "UTC" }"#)));
    assert!(
        rendered.contains("\n[agent]\nenvironment = { TZ = \"UTC\" }\n"),
        "{rendered}"
    );
    refused_at(&format!("{VALID}\n\n[agent]\n"), "agent");
    refused_at(
        &format!("{VALID}\n\n[agent]\nenvironment = {{}}\nmemory_bytes = 1\n"),
        "agent",
    );
}

/// `{database_url}` is the one placeholder; `{{` and `}}` are literal
/// braces; `{database_url}` needs `[data]`; the table is bounded as a
/// suite's.
#[test]
fn agent_environment_placeholders() {
    let c = accepted(&with_agent(
        r#"{ DATABASE_URL = "{database_url}", JSON = "{{x}}" }"#,
    ));
    assert_eq!(
        c.agent.environment.0[0].1.slots().collect::<Vec<_>>(),
        [Placeholder::DatabaseUrl]
    );
    assert_eq!(c.agent.environment.0[1].1.slots().count(), 0);
    for refused in [
        "{junit}",
        "{seed_url}",
        "{database}",
        "{test_file}",
        "{nope}",
    ] {
        refused_at(
            &with_agent(&format!("{{ X = \"{refused}\" }}")),
            "agent.environment.X",
        );
    }
    // Without [data] the copy has no URL.
    let no_data = with_agent(r#"{ DATABASE_URL = "{database_url}" }"#);
    let start = no_data.find("\n[data]\n").expect("[data]");
    let end = no_data.find("\n[tests]\n").expect("[tests]");
    let mut no_data = format!("{}{}", &no_data[..start], &no_data[end..]);
    no_data = no_data.replace(r#", DATABASE_URL = "{database_url}" }"#, " }");
    let detail = refused_at(&no_data, "agent.environment");
    assert!(detail.contains("[data]"), "{detail}");
    // Bounded like a suite's environment.
    let many: Vec<String> = (0..=64).map(|n| format!("V{n} = \"x\"")).collect();
    refused_at(
        &with_agent(&format!("{{ {} }}", many.join(", "))),
        "agent.environment",
    );
}

/// The shipped replicas give their agent job the variables their suites
/// use, `{database_url}` the run's copy, and never `HOME`.
#[test]
fn shipped_replicas_have_agent_environments() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let load_at = |rel: &str| {
        let bytes = std::fs::read(dir.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        load(
            &ReplicaConfig {
                bytes,
                origin: ImageOrigin::Operator,
            },
            &LoadPolicy::default(),
        )
        .unwrap_or_else(|e| panic!("{rel}: {e:?}"))
    };
    for (rel, want) in [
        (
            "replicas/cal-diy.toml",
            &["DATABASE_URL", "DATABASE_DIRECT_URL", "TZ", "CI"][..],
        ),
        (
            "replicas/documenso.toml",
            &[
                "NEXT_PRIVATE_DATABASE_URL",
                "NEXT_PRIVATE_DIRECT_DATABASE_URL",
                "TZ",
                "CI",
            ][..],
        ),
        ("replicas/twenty.toml", &["TZ"][..]),
        (
            "crates/boneli-acceptance/fixtures/replica-node/replica.toml",
            &["DATABASE_URL"][..],
        ),
    ] {
        let c = load_at(rel);
        let names: Vec<&str> = c
            .agent
            .environment
            .0
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(names, want, "{rel}");
        for (name, value) in &c.agent.environment.0 {
            if name.contains("DATABASE") {
                assert_eq!(
                    value.slots().collect::<Vec<_>>(),
                    [Placeholder::DatabaseUrl],
                    "{rel} {name}"
                );
            }
        }
    }
}

/// A folder the scratch reset would make at or beneath the agent
/// adapter's own folder is refused at load, naming its key (ADR-098, D4):
/// the reset at the end of an agent job's open would make it, and every
/// agent job would then fail at the adapter's first writer.
#[test]
fn scratch_folders_beside_the_agent_files_are_refused() {
    let junit =
        |path: &str| valid_with(r#"junit = "/tmp/junit.xml""#, &format!("junit = {path:?}"));
    for path in ["/tmp/boneli/junit.xml", "/tmp/boneli/r/junit.xml"] {
        let detail = refused_at(&junit(path), "tests.junit");
        assert!(
            detail.contains("/tmp/boneli") && detail.contains("ADR-098, D4"),
            "{detail}"
        );
    }
    refused_at(
        &scratch_config(Some("/tmp/boneli"), None, None),
        "tests.suite[0].environment.HOME",
    );
    refused_at(
        &scratch_config(None, Some("/tmp/boneli/t"), None),
        "tests.suite[0].environment.TMPDIR",
    );
    refused_at(
        &scratch_config(None, None, Some("/tmp/boneli/home")),
        "checks.lint.environment.HOME",
    );
    // Neighbours, and a report file named like the folder, make no
    // folder there and load.
    assert_eq!(
        scratch_folders_of(&junit("/tmp/bonelix/junit.xml")),
        ["/tmp/bonelix"]
    );
    assert!(scratch_folders_of(&junit("/tmp/boneli")).is_empty());
    assert_eq!(
        scratch_folders_of(&scratch_config(
            Some("/tmp/boneli2"),
            Some("/dev/shm/boneli"),
            None
        )),
        ["/dev/shm/boneli", "/tmp/boneli2"]
    );
    assert_eq!(crate::config::AGENT_FILES_DIR, "/tmp/boneli");
}
