//! The format's and the verdict's edge cases (#13, ADR-058).

use boneli_app::{
    CaseOutcome, ExitStatus, ImageOrigin, Refusals, RelativePath, ReplicaConfig, ReplicaError,
    TestCase,
};

use crate::config::{
    Arch, Config, GITHUB_DOMAINS, LoadPolicy, MAX_CONTAINERS, MAX_EGRESS, MAX_LIVE_COPIES, load,
};
use crate::junit::write_vitest_shape;
use crate::template::Placeholder;
use crate::verdict::{SuiteOutput, baseline, single, single_test};

const NODE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// A configuration that passes every rule: two containers, a database
/// service, data, one suite. The last key of the file is the last suite's
/// `environment`, so every proper prefix lacks a required key.
const VALID: &str = r#"format = 1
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
max_live_copies = 2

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
min_passed = 100
quarantine = [{ file = "src/flaky.test.ts", name = "flaky > sometimes", reason = "fails 1 run in 3", arch = "arm64" }]

[[tests.suite]]
name = "unit"
suffixes = [".test.ts", ".test.tsx"]
baseline = ["/workspace/node_modules/.bin/vitest", "run", "--reporter=junit", "--outputFile.junit={junit}"]
single = ["/workspace/node_modules/.bin/vitest", "run", "{test_file}", "-t", "{test_name_pattern}", "--reporter=junit", "--outputFile.junit={junit}"]
wall_ms = 2400000
output_bytes = 8388608
environment = { TZ = "UTC", DATABASE_URL = "{database_url}" }"#;

/// A suite inserted before the last one.
const TIMEZONE_SUITE: &str = r#"[[tests.suite]]
name = "timezone"
suffixes = [".timezone.test.ts"]
baseline = ["/workspace/node_modules/.bin/vitest", "run", "--reporter=junit", "--outputFile.junit={junit}"]
single = ["/workspace/node_modules/.bin/vitest", "run", "{test_file}", "-t", "{test_name_pattern}", "--reporter=junit", "--outputFile.junit={junit}"]
wall_ms = 600000
output_bytes = 8388608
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
    assert_eq!(data.max_live_copies, 2);
    assert_eq!(data.seed_database, "app_seed");
    assert_eq!(
        c.tests.suites[0].single.program,
        "/workspace/node_modules/.bin/vitest"
    );
    assert_eq!(c.tests.quarantine[0].arch, Some(Arch::Arm64));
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
        &valid_with("arch = \"arm64\" }", "arch = \"arm64\", os = \"linux\" }"),
        "tests.quarantine[0].os: unknown key",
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
    let bare = edit(&bare, "quarantine = [", "# no quarantine [");
    let bare = edit(
        &bare,
        "[repository]\nurl = \"https://example.com/acme/app\"\ncommit = \"0123456789abcdef0123456789abcdef01234567\"\n",
        "",
    );
    let c = accepted(&bare);
    assert!(c.services.is_empty() && c.setup.is_empty() && c.repository.is_none());
    assert!(c.tests.quarantine.is_empty());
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

    // Live copies: 1 and 8 accepted, 0 and 9 refused.
    let copies = |n: u64| valid_with("max_live_copies = 2", &format!("max_live_copies = {n}"));
    for n in [1, MAX_LIVE_COPIES] {
        assert_eq!(accepted(&copies(n)).data.expect("data").max_live_copies, n);
    }
    for n in [0, MAX_LIVE_COPIES + 1] {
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
    refused_at(
        &valid_with(
            "quarantine = [{ file = \"src/flaky.test.ts\", name = \"flaky > sometimes\", reason = \"fails 1 run in 3\", arch = \"arm64\" }]",
            "quarantine = [{ file = \"src/flaky.test.ts\", name = \"flaky > sometimes\", reason = \"a\" }, { file = \"src/flaky.test.ts\", name = \"flaky > sometimes\", reason = \"b\", arch = \"arm64\" }]",
        ),
        "tests.quarantine[1]",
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
    let none = agent(VALID, &LoadPolicy::default());
    assert!(
        matches!(&none, Err(ReplicaError::Config { detail }) if detail.contains("operator's list")),
        "{none:?}"
    );
    let policy = LoadPolicy::new(&["REGISTRY.npmjs.org:443"]).expect("a valid policy");
    assert_eq!(policy.agent_egress(), ["registry.npmjs.org:443"]);
    let loaded = agent(VALID, &policy).expect("on the list");
    assert_eq!(loaded.origin, ImageOrigin::Agent);
    // The operator's own configuration needs no list.
    assert_eq!(accepted(VALID).origin, ImageOrigin::Operator);
    // The policy itself follows the same rules.
    for bad in ["github.com:443", "1.2.3.4:443", "registry.npmjs.org:80"] {
        assert!(LoadPolicy::new(&[bad]).is_err(), "{bad}");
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
    // A variable of the suite tells both commands.
    let by_env = valid_with(baseline_args, "\"run\"]");
    let by_env = edit(&by_env, single_args, "\"-t\", \"{test_name_pattern}\"]");
    let by_env = edit(
        &by_env,
        "TZ = \"UTC\",",
        "TZ = \"UTC\", VITEST_JUNIT_OUTPUT = \"{junit}\",",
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
    // A skipped case is no pass, and quarantine does not apply.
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

/// The fixture with another minimum of passing cases.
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
            Arch::Amd64,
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
        Arch::Amd64,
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
            let got = baseline(&tests, Arch::Amd64, vec![output("unit", status, report)])
                .expect("judged");
            assert!(!got.green, "{status:?} {}", report.is_some());
        }
    }
    // A judged exit without a readable report is NoReport.
    for status in [ExitStatus::Code(0), ExitStatus::Code(1)] {
        let got = baseline(&tests, Arch::Amd64, vec![output("unit", status, None)]);
        assert!(
            matches!(got, Err(ReplicaError::NoReport { .. })),
            "{status:?}"
        );
        let mut cut = output("unit", status, Some(&cases));
        if let Some(r) = cut.report.as_mut() {
            r.truncate(r.len() - 1);
        }
        let got = baseline(&tests, Arch::Amd64, vec![cut]);
        assert!(
            matches!(got, Err(ReplicaError::NoReport { .. })),
            "{status:?}"
        );
    }
    // A report over report_bytes is not read.
    let small = accepted(&valid_with("report_bytes = 33554432", "report_bytes = 10")).tests;
    let got = baseline(
        &small,
        Arch::Amd64,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    );
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("report_bytes")),
        "{got:?}"
    );
}

fn flaky(outcome: CaseOutcome) -> TestCase {
    tc("src/flaky.test.ts", "flaky > sometimes", outcome)
}

#[test]
fn quarantined_failure_with_exit_1_is_green() {
    let tests = tests_with_min(100);
    let mut cases = passing(100);
    cases.push(flaky(CaseOutcome::Failed));
    let got = baseline(
        &tests,
        Arch::Arm64,
        vec![output("unit", ExitStatus::Code(1), Some(&cases))],
    )
    .expect("judged");
    assert!(got.green);
    assert_eq!(got.count(CaseOutcome::Failed), 1);
    // The run says it is green through quarantine.
    assert_eq!(got.runs[0].quarantined, 1);
    // An errored quarantined case counts the same.
    cases.pop();
    cases.push(flaky(CaseOutcome::Errored));
    assert!(
        baseline(
            &tests,
            Arch::Arm64,
            vec![output("unit", ExitStatus::Code(1), Some(&cases))]
        )
        .expect("judged")
        .green
    );
    // One failure outside the quarantine is not green, and only the
    // quarantined one is counted.
    cases.push(tc("src/a.test.ts", "case 0", CaseOutcome::Failed));
    let got = baseline(
        &tests,
        Arch::Arm64,
        vec![output("unit", ExitStatus::Code(1), Some(&cases))],
    )
    .expect("judged");
    assert!(!got.green);
    assert_eq!(got.runs[0].quarantined, 1);
    // A clean run counts none, and neither does a quarantined case that
    // passed.
    let mut clean = passing(100);
    clean.push(flaky(CaseOutcome::Passed));
    let got = baseline(
        &tests,
        Arch::Arm64,
        vec![output("unit", ExitStatus::Code(0), Some(&clean))],
    )
    .expect("judged");
    assert!(got.green);
    assert_eq!(got.runs[0].quarantined, 0);
    // On another architecture the entry does not apply, so nothing counts.
    let mut other = passing(100);
    other.push(flaky(CaseOutcome::Failed));
    let got = baseline(
        &tests,
        Arch::Amd64,
        vec![output("unit", ExitStatus::Code(1), Some(&other))],
    )
    .expect("judged");
    assert!(!got.green);
    assert_eq!(got.runs[0].quarantined, 0);
}

/// Quarantine cannot hide a failure the report itself counts outside its
/// cases: a suite whose `failures` and `errors` exceed its failed and
/// errored cases is `NoReport`, not green (review of #13 part 2, finding
/// 2). Whether vitest and Node count such failures is measured in parts 3
/// and 4 (ADR-058, D7).
#[test]
fn quarantine_does_not_hide_a_counted_failure_outside_the_cases() {
    let tests = tests_with_min(100);
    let mut cases = passing(100);
    cases.push(flaky(CaseOutcome::Failed));
    let honest = write_vitest_shape(&cases);
    let got = baseline(
        &tests,
        Arch::Arm64,
        vec![SuiteOutput {
            suite: String::from("unit"),
            status: ExitStatus::Code(1),
            report: Some(honest.clone().into_bytes()),
            refusals: Refusals::none(),
        }],
    )
    .expect("judged");
    assert!(got.green && got.runs[0].quarantined == 1);
    // The root counts one error more than its cases hold.
    let more = honest.replacen("errors=\"0\"", "errors=\"1\"", 1);
    assert_ne!(more, honest);
    for status in [ExitStatus::Code(1), ExitStatus::Code(0)] {
        let got = baseline(
            &tests,
            Arch::Arm64,
            vec![SuiteOutput {
                suite: String::from("unit"),
                status,
                report: Some(more.clone().into_bytes()),
                refusals: Refusals::none(),
            }],
        );
        assert!(
            matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("outside every case")),
            "{status:?}: {got:?}"
        );
    }
    // A signal leaves it unread and not green.
    let got = baseline(
        &tests,
        Arch::Arm64,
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
fn quarantine_per_arch() {
    let tests = tests_with_min(100);
    let mut cases = passing(100);
    cases.push(flaky(CaseOutcome::Failed));
    let on = |arch| {
        baseline(
            &tests,
            arch,
            vec![output("unit", ExitStatus::Code(1), Some(&cases))],
        )
        .expect("judged")
        .green
    };
    assert!(on(Arch::Arm64));
    assert!(!on(Arch::Amd64));
    // An entry without `arch` applies on both.
    let both = accepted(&valid_with(", arch = \"arm64\" }", " }")).tests;
    for arch in [Arch::Amd64, Arch::Arm64] {
        let got = baseline(
            &both,
            arch,
            vec![output("unit", ExitStatus::Code(1), Some(&cases))],
        )
        .expect("judged");
        assert!(got.green, "{arch:?}");
    }
    refused_at(
        &valid_with("arch = \"arm64\"", "arch = \"aarch64\""),
        "tests.quarantine[0].arch",
    );
}

#[test]
fn exit_status_and_report_disagree() {
    let tests = tests_with_min(50);
    let mut cases = passing(50);
    // Exit 1 with every case passed: a contradiction, never a pass.
    let got = baseline(
        &tests,
        Arch::Amd64,
        vec![output("unit", ExitStatus::Code(1), Some(&cases))],
    );
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("disagree")),
        "{got:?}"
    );
    // Exit 0 with a failure, even a quarantined one: not green.
    cases.push(tc("src/a.test.ts", "broken", CaseOutcome::Failed));
    let got = baseline(
        &tests,
        Arch::Amd64,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    )
    .expect("judged");
    assert!(!got.green);
    cases.pop();
    cases.push(flaky(CaseOutcome::Failed));
    let got = baseline(
        &tests,
        Arch::Arm64,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    )
    .expect("judged");
    assert!(!got.green);
}

fn quarantine_entries(n: usize) -> String {
    let entries: Vec<String> = (0..n)
        .map(|k| format!("{{ file = \"src/q.test.ts\", name = \"case {k}\", reason = \"r\" }}"))
        .collect();
    format!("quarantine = [{}]", entries.join(", "))
}

#[test]
fn quarantine_bound() {
    let with = |n: usize| {
        let text = valid_with("min_passed = 100", "min_passed = 5000");
        edit(
            &text,
            "quarantine = [{ file = \"src/flaky.test.ts\", name = \"flaky > sometimes\", reason = \"fails 1 run in 3\", arch = \"arm64\" }]",
            &quarantine_entries(n),
        )
    };
    assert_eq!(accepted(&with(100)).tests.quarantine.len(), 100);
    let detail = refused_at(&with(101), "tests.quarantine");
    assert!(detail.contains("5050"), "{detail}");
    // With min_passed 100: 2 entries, not 3.
    let small = |n: usize| {
        edit(
            VALID,
            "quarantine = [{ file = \"src/flaky.test.ts\", name = \"flaky > sometimes\", reason = \"fails 1 run in 3\", arch = \"arm64\" }]",
            &quarantine_entries(n),
        )
    };
    accepted(&small(2));
    refused_at(&small(3), "tests.quarantine");
    for (from, to) in [
        ("reason = \"fails 1 run in 3\"", "reason = \" \""),
        ("name = \"flaky > sometimes\"", "name = \"\""),
        ("name = \"flaky > sometimes\"", "name = \"a\\nb\""),
        (
            "file = \"src/flaky.test.ts\"",
            "file = \"/src/flaky.test.ts\"",
        ),
    ] {
        refused_at(&valid_with(from, to), "tests.quarantine[0]");
    }
}

#[test]
fn stale_quarantine_entry_refused() {
    let tests = tests_with_min(50);
    let got = baseline(
        &tests,
        Arch::Arm64,
        vec![output("unit", ExitStatus::Code(0), Some(&passing(50)))],
    );
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains("stale")),
        "{got:?}"
    );
    // An entry for the other architecture is not checked here.
    assert!(
        baseline(
            &tests,
            Arch::Amd64,
            vec![output("unit", ExitStatus::Code(0), Some(&passing(50)))]
        )
        .expect("judged")
        .green
    );
    // A quarantined case that passes now is still there, so not stale.
    let mut cases = passing(50);
    cases.push(flaky(CaseOutcome::Passed));
    assert!(
        baseline(
            &tests,
            Arch::Arm64,
            vec![output("unit", ExitStatus::Code(0), Some(&cases))]
        )
        .expect("judged")
        .green
    );
}

#[test]
fn baseline_needs_every_suite_in_order() {
    let config = two_suites();
    let cases = passing(100);
    let got = baseline(
        &config.tests,
        Arch::Amd64,
        vec![output("unit", ExitStatus::Code(0), Some(&cases))],
    );
    assert!(matches!(got, Err(ReplicaError::Failed { .. })), "{got:?}");
    let got = baseline(
        &config.tests,
        Arch::Amd64,
        vec![
            output("unit", ExitStatus::Code(0), Some(&cases)),
            output("timezone", ExitStatus::Code(0), Some(&[])),
        ],
    );
    assert!(matches!(got, Err(ReplicaError::Failed { .. })), "{got:?}");
    let zone = [tc("src/a.timezone.test.ts", "dst", CaseOutcome::Passed)];
    let got = baseline(
        &config.tests,
        Arch::Amd64,
        vec![
            output("timezone", ExitStatus::Code(0), Some(&zone)),
            output("unit", ExitStatus::Code(0), Some(&cases)),
        ],
    )
    .expect("judged");
    assert!(got.green);
    assert_eq!(got.runs.len(), 2);
}

/// A baseline suite that exits 0 with no case ran nothing: not green,
/// though the other suites reach `min_passed` on their own (review of #13
/// part 2, finding 4).
#[test]
fn empty_suite_is_never_green() {
    let config = two_suites();
    let cases = passing(100);
    let zone = [tc("src/a.timezone.test.ts", "dst", CaseOutcome::Passed)];
    for (name, timezone) in [("empty", &[][..]), ("one case", &zone[..])] {
        let got = baseline(
            &config.tests,
            Arch::Amd64,
            vec![
                output("timezone", ExitStatus::Code(0), Some(timezone)),
                output("unit", ExitStatus::Code(0), Some(&cases)),
            ],
        )
        .expect("judged");
        assert_eq!(got.green, name == "one case", "{name}: {got:?}");
        assert_eq!(
            got.count(CaseOutcome::Passed),
            100 + u64::from(name == "one case")
        );
    }
    // A single suite with no case is not green either.
    let got = baseline(
        &tests_with_min(50),
        Arch::Amd64,
        vec![output("unit", ExitStatus::Code(0), Some(&[]))],
    )
    .expect("judged");
    assert!(!got.green);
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
    refused_at(
        &valid_with("min_passed = 100", "min_passed = 0"),
        "tests.min_passed",
    );
    refused_at(
        &valid_with("min_passed = 100", "min_passed = 100001"),
        "tests.min_passed",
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
