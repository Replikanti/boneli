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
runner_paths = ["vitest.config.ts"]

[[tests.suite]]
name = "unit"
suffixes = [".test.ts", ".test.tsx"]
baseline = ["/workspace/node_modules/.bin/vitest", "run", "--reporter=junit", "--outputFile.junit={junit}"]
single = ["/workspace/node_modules/.bin/vitest", "run", "{test_file}", "-t", "{test_name_pattern}", "--reporter=junit", "--outputFile.junit={junit}"]
exclude_arm64 = ["--exclude", "src/flaky.test.ts"]
wall_ms = 2400000
output_bytes = 8388608
min_passed = 100
environment = { TZ = "UTC", DATABASE_URL = "{database_url}" }"#;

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
    let bare = edit(
        &bare,
        "exclude_arm64 = [\"--exclude\", \"src/flaky.test.ts\"]\n",
        "",
    );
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
        cases[1].outcome = outcome;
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
        cases[0].outcome = outcome;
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
        matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("report_bytes")),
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
            matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("disagree")),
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
            matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("outside every case")),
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
        matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("disagree")),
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
    let both = accepted(&valid_with(
        "exclude_arm64 = [\"--exclude\", \"src/flaky.test.ts\"]",
        "exclude_amd64 = [\"--exclude\", \"src/{{a,b}}.test.ts\"]\nexclude_arm64 = [\"--exclude\", \"src/c.test.ts\"]",
    ));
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

// ------------------------------------------- runner paths (ADR-063, D2)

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
