//! The keys and the file rules.

use super::*;

use std::os::unix::fs::{PermissionsExt, symlink};

use crate::work::tests::Scratch;

use boneli_agent_claude_code::MAX_MODEL_BYTES;
use boneli_app::{CatalogueImage, PodLimits};
use boneli_domain::BuildBudget;

/// The least a file holds.
pub(crate) const LEAST: &str = "\
work = \"/w\"
[store]
root = \"/s\"
[images]
root = \"/i\"
[sandbox.linux]
shim = \"/shim\"
[egress]
binary = \"/e\"
";

fn problems(text: &str) -> Vec<String> {
    match parse(text.as_bytes()) {
        Err(e) => {
            assert!(!e.problems.is_empty());
            e.problems
        }
        Ok(got) => panic!("{text}\nloaded as {got:?}"),
    }
}

/// [`LEAST`] with `from` replaced by `to`.
fn with(from: &str, to: &str) -> String {
    assert!(LEAST.contains(from), "{from}");
    LEAST.replacen(from, to, 1)
}

/// [`LEAST`] with `keys` in table `table`.
fn also(table: &str, keys: &str) -> String {
    let header = format!("[{table}]\n");
    if LEAST.contains(&header) {
        with(&header, &format!("{header}{keys}\n"))
    } else {
        format!("{LEAST}{header}{keys}\n")
    }
}

fn load_text(text: &str) -> Config {
    parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text}\n{e}"))
}

#[test]
fn least_config_has_the_defaults() {
    assert_eq!(
        load_text(LEAST),
        Config {
            work: "/w".into(),
            store_root: "/s".into(),
            images: Images {
                root: "/i".into(),
                cache_budget: 21_488_017_408,
                policy: ImagePolicy::absent(),
            },
            sandbox: SandboxChoice {
                adapter: None,
                linux: LinuxKeys {
                    shim: Some("/shim".into()),
                    layer_disk_budget: 12_884_901_888,
                    total_layer_disk_budget: 26_843_545_600,
                    overrides: HostOverrides::default(),
                },
            },
            tls: Tls::default(),
            egress: EgressBinary {
                binary: "/e".into(),
                nat64_prefixes: Vec::new(),
            },
            trust: None,
            claude_code: None,
            replica_user: DEFAULT_REPLICA_USER,
            replica_agent: None,
            env_builder: None,
            debug: None,
            forge: None,
        }
    );
}

/// Every key set, each read into its own field.
#[test]
fn every_key_is_read() {
    let text = r#"
work = "/w"
[store]
root = "/s"
[images]
root = "/i"
cache_budget = 5
[sandbox]
adapter = "linux"
[sandbox.linux]
shim = "/shim"
layer_disk_budget = 6
total_layer_disk_budget = 7
[sandbox.linux.overrides]
allow_module_autoload = true
allow_runner_swap = false
[tls]
classical_hosts = ["a.example", "192.0.2.1", "2001:db8::1"]
proxy = "Proxy.example:3128"
[egress]
binary = "/e"
nat64_prefixes = ["64:ff9b::/96", "2001:db8::/32"]
"#;
    let config = load_text(text);
    assert_eq!(config.images.cache_budget, 5);
    assert_eq!(config.sandbox.adapter.as_deref(), Some("linux"));
    assert_eq!(config.sandbox.linux.layer_disk_budget, 6);
    assert_eq!(config.sandbox.linux.total_layer_disk_budget, 7);
    assert_eq!(
        config.sandbox.linux.overrides,
        HostOverrides {
            allow_module_autoload: true,
            ..HostOverrides::default()
        }
    );
    let hosts: Vec<_> = config.tls.classical_hosts.iter().collect();
    assert_eq!(hosts, ["192.0.2.1", "2001:db8::1", "a.example"]);
    assert_eq!(
        config.tls.proxy,
        Some((String::from("proxy.example"), 3128))
    );
    assert_eq!(
        config.egress.nat64_prefixes,
        ["64:ff9b::/96", "2001:db8::/32"]
    );
}

#[test]
fn empty_config_names_every_missing_key() {
    let missing = [
        "work",
        "store.root",
        "images.root",
        "sandbox.linux.shim",
        "egress.binary",
    ]
    .map(|k| format!("{k} is missing"));
    assert_eq!(problems(""), missing);
    // The shim belongs to the Linux adapter, named or by default.
    assert!(problems("[sandbox]\nadapter = \"linux\"").contains(&missing[3]));
    assert!(!problems("[sandbox]\nadapter = \"other\"").contains(&missing[3]));
}

#[test]
fn unknown_key_names_its_path() {
    for (text, want) in [
        (format!("wrok = 1\n{LEAST}"), "wrok"),
        (format!("{LEAST}[nothing]\n"), "nothing"),
        (also("images", "cache = 1"), "images.cache"),
        (also("sandbox.linux", "Shim = 1"), "sandbox.linux.Shim"),
        (
            also("sandbox.linux.overrides", "allow_all = true"),
            "sandbox.linux.overrides.allow_all",
        ),
        (also("tls", "\"a b\\n\" = 1"), "tls.\"a b\\n\""),
    ] {
        assert_eq!(
            problems(&text),
            [format!("{want} is no key this program knows")],
            "{text}"
        );
    }
}

#[test]
fn wrong_type_names_key_and_type() {
    for (text, want) in [
        (
            with("\"/w\"", "1"),
            "work must be a string, it is an integer",
        ),
        (
            with("[store]\nroot = \"/s\"", "[[store]]\nroot = \"/s\""),
            "store must be a table, it is an array",
        ),
        (
            also("images", "cache_budget = \"5\""),
            "images.cache_budget must be an integer, it is a string",
        ),
        (
            also("sandbox.linux.overrides", "allow_runner_swap = 1"),
            "sandbox.linux.overrides.allow_runner_swap must be a boolean, it is an integer",
        ),
        (
            also("tls", "classical_hosts = \"a.example\""),
            "tls.classical_hosts must be an array of strings, it is a string",
        ),
        (
            also("tls", "classical_hosts = [\"a.example\", true]"),
            "tls.classical_hosts[1] must be a string, it is a boolean",
        ),
        (
            also("tls", "proxy = {}"),
            "tls.proxy must be a string, it is a table",
        ),
        (
            also("sandbox", "adapter = 1"),
            "sandbox.adapter must be a string, it is an integer",
        ),
        (
            also("sandbox", "adapter = [\"linux\"]"),
            "sandbox.adapter must be a string, it is an array",
        ),
    ] {
        assert_eq!(problems(&text), [want], "{text}");
    }
    // A TOML error says where.
    let why = problems("work = /w").join("");
    assert!(why.contains("line 1"), "{why}");
}

#[test]
fn config_paths_are_absolute_and_plain() {
    for key in ["/w", "/s", "/i", "/shim", "/e"] {
        for (value, want) in [
            ("w", "absolute"),
            ("~/w", "absolute"),
            ("", "absolute"),
            ("./w", "absolute"),
            ("/a/./w", "component"),
            ("/a/../w", "component"),
            ("/..", "component"),
            ("/w\\u0000", "NUL"),
        ] {
            let text = with(&format!("\"{key}\""), &format!("\"{value}\""));
            let got = problems(&text);
            assert_eq!(got.len(), 1, "{text}: {got:?}");
            assert!(got[0].contains(want), "{text}: {got:?}");
        }
    }
    // Names with dots are names.
    load_text(&with("\"/w\"", "\"/.w/..a/b..\""));
}

/// No Linux file system takes a name of more than 255 bytes (`NAME_MAX`),
/// so such a path cannot be made or opened, and a run would refuse it at
/// its first `mkdir` (review of #341: `boneli check` let a missing
/// `store.root` with one through).
#[test]
fn path_components_fit_a_name() {
    let name = |n: usize| "c".repeat(n);
    for key in ["/s", "/i", "/shim", "/e"] {
        load_text(&with(
            &format!("\"{key}\""),
            &format!("\"/a/{}/b\"", name(255)),
        ));
        for long in [
            format!("/a/{}/b", name(256)),
            format!("/{}", name(256)),
            format!("/a/{}", name(4096)),
        ] {
            let got = problems(&with(&format!("\"{key}\""), &format!("\"{long}\"")));
            assert_eq!(got.len(), 1, "{key}: {got:?}");
            assert!(
                got[0].ends_with(" must not have a component of more than 255 bytes"),
                "{key}: {got:?}"
            );
        }
    }
    // Bytes, not characters: 128 two-byte characters are 256 bytes.
    let wide = "\u{e9}".repeat(128);
    let got = problems(&with("\"/s\"", &format!("\"/a/{wide}\"")));
    assert_eq!(
        got,
        ["store.root must not have a component of more than 255 bytes"]
    );
}

#[test]
fn work_path_length_bound() {
    let path = |n: usize| format!("/{}", "w".repeat(n - 1));
    for (n, ok) in [(73, true), (74, false)] {
        let got = parse(with("/w", &path(n)).as_bytes());
        assert_eq!(got.is_ok(), ok, "{n}: {got:?}");
    }
    for c in [",", ":", "\\\\"] {
        let got = problems(&with("/w", &format!("/w{c}x")));
        assert!(got[0].starts_with("work must not contain"), "{got:?}");
    }
    // Short as written, long once resolved; the last part does not exist.
    let scratch = Scratch::new();
    let long = scratch.path().join("d".repeat(80));
    fs::create_dir(&long).expect("mkdir");
    let link = scratch.path().join("l");
    symlink(&long, &link).expect("symlink");
    for work in [link.clone(), link.join("new")] {
        let work = work.to_str().expect("UTF-8");
        assert!(work.len() < 73, "{work}");
        let got = problems(&with("/w", work));
        assert!(got[0].contains("73 bytes"), "{got:?}");
    }
    load_text(&with(
        "/w",
        scratch.path().join("x").to_str().expect("UTF-8"),
    ));
}

/// [`LEAST`] with the three directories.
fn dirs(work: &str, store: &str, images: &str) -> String {
    LEAST
        .replacen("\"/w\"", &format!("\"{work}\""), 1)
        .replacen("\"/s\"", &format!("\"{store}\""), 1)
        .replacen("\"/i\"", &format!("\"{images}\""), 1)
}

/// `work` and the two stores each take or remove names in their directory
/// as their own, so none may be, hold or lie in another.
#[test]
fn the_directories_are_apart() {
    for (work, store, images, want) in [
        (
            "/a",
            "/a",
            "/i",
            "store.root must not be the directory of work",
        ),
        (
            "/a",
            "/s",
            "/a",
            "images.root must not be the directory of work",
        ),
        (
            "/w",
            "/a",
            "/a",
            "images.root must not be the directory of store.root",
        ),
        // The sweep would take it for a dead process's.
        (
            "/a",
            "/a/p-1-1",
            "/i",
            "store.root must not lie inside work",
        ),
        ("/a", "/a/b/c", "/i", "store.root must not lie inside work"),
        ("/a/b", "/a", "/i", "work must not lie inside store.root"),
        ("/a", "/s", "/a/b", "images.root must not lie inside work"),
        ("/a/b", "/s", "/a", "work must not lie inside images.root"),
        (
            "/w",
            "/a",
            "/a/b",
            "images.root must not lie inside store.root",
        ),
        (
            "/w",
            "/a/b",
            "/a",
            "store.root must not lie inside images.root",
        ),
        ("/", "/s", "/nowhere", "store.root must not lie inside work"),
        // Spellings of one path.
        (
            "/a/",
            "//a",
            "/i",
            "store.root must not be the directory of work",
        ),
        (
            "/a//b",
            "/a/b/",
            "/i",
            "store.root must not be the directory of work",
        ),
    ] {
        let got = problems(&dirs(work, store, images));
        let want = format!("{want}, also with symlinks resolved and through bind mounts");
        assert_eq!(got[0], want, "{work} {store} {images}: {got:?}");
        assert_eq!(got.len(), if work == "/" { 2 } else { 1 }, "{got:?}");
    }
    // Neighbours, also when one name starts with the other's.
    load_text(&dirs("/a/w", "/a/w2", "/a/w.i"));
    load_text(&dirs("/a/b/w", "/a/w", "/a/b/i"));
}

/// The same through symlinks, above the directories and as one of them,
/// whether the directories are there or not.
#[test]
fn a_symlink_does_not_hide_a_shared_directory() {
    let scratch = Scratch::new();
    let real = scratch.path().join("real");
    fs::create_dir_all(real.join("there")).expect("mkdir");
    symlink(&real, scratch.path().join("link")).expect("symlink");
    symlink(real.join("there"), scratch.path().join("direct")).expect("symlink");
    let at = |p: &str| scratch.path().join(p).to_str().expect("UTF-8").to_owned();
    let same = "store.root must not be the directory of work";
    let inside = "store.root must not lie inside work";
    let around = "work must not lie inside store.root";
    for (work, store, want) in [
        ("real/there", "link/there", same),
        ("link/there", "real/there", same),
        ("real/there", "direct", same),
        ("direct", "link/there", same),
        ("real/new", "link/new", same),
        ("real/new/er", "link/new/er", same),
        ("real/there", "direct/new", inside),
        ("link/new", "real/new/a/b", inside),
        ("direct/new", "real", around),
    ] {
        let got = problems(&dirs(&at(work), &at(store), "/i"));
        let want = format!("{want}, also with symlinks resolved and through bind mounts");
        assert_eq!(got, [want], "{work} {store}");
    }
    load_text(&dirs(&at("real/there"), &at("link/other"), "/i"));
    load_text(&dirs(&at("direct"), &at("link/there2"), "/i"));
}

#[test]
fn layer_budget_defaults_and_passthrough() {
    let budgets = |text: &str| {
        let linux = load_text(text).sandbox.linux;
        (linux.layer_disk_budget, linux.total_layer_disk_budget)
    };
    assert_eq!(budgets(LEAST), (12_884_901_888, 26_843_545_600));
    let keys = "layer_disk_budget = 100000\ntotal_layer_disk_budget = 5000";
    assert_eq!(budgets(&also("sandbox.linux", keys)), (100_000, 5_000));
    assert_eq!(
        budgets(&also("sandbox.linux", "layer_disk_budget = 0")),
        (0, 26_843_545_600)
    );
    for key in ["layer_disk_budget", "total_layer_disk_budget"] {
        assert_eq!(
            problems(&also("sandbox.linux", &format!("{key} = -1"))),
            [format!("sandbox.linux.{key} must not be negative")]
        );
    }
    for (value, want) in [("0", "larger than 0"), ("-1", "negative")] {
        let got = problems(&also("images", &format!("cache_budget = {value}")));
        assert!(got.len() == 1 && got[0].contains(want), "{got:?}");
    }
}

/// Each key sets its own field and no other.
#[test]
fn every_override_has_a_key() {
    let mut seen = Vec::new();
    for (key, _) in override_keys(&mut HostOverrides::default()) {
        let text = also("sandbox.linux.overrides", &format!("{key} = true"));
        let got = load_text(&text).sandbox.linux.overrides;
        let mut want = HostOverrides::default();
        match key {
            "allow_runner_swap" => want.allow_runner_swap = true,
            "allow_module_autoload" => want.allow_module_autoload = true,
            "allow_supplementary_groups" => want.allow_supplementary_groups = true,
            "allow_binfmt_interpreters" => want.allow_binfmt_interpreters = true,
            "allow_ext4_fast_commit" => want.allow_ext4_fast_commit = true,
            "allow_yama_ptrace_scope" => want.allow_yama_ptrace_scope = true,
            other => panic!("{other}"),
        }
        assert_eq!(got, want, "{key}");
        seen.push(key);
    }
    assert_eq!(seen.len(), 6);
}

#[test]
fn classical_host_entries_are_canonical() {
    for bad in [
        "Registry.example.com",
        "registry.example.com.",
        "registry.example.com:443",
        "*.example.com",
        "[::1]",
        "",
        "0:0:0:0:0:0:0:1",
        "user@a.example",
        "a.example/x",
        " a.example",
        "127.1",
    ] {
        let got = problems(&also("tls", &format!("classical_hosts = [\"{bad}\"]")));
        assert_eq!(got.len(), 1, "{bad}: {got:?}");
        assert!(got[0].starts_with("tls.classical_hosts[0] "), "{got:?}");
    }
    let twice = "classical_hosts = [\"a.example\", \"b.example\", \"a.example\"]";
    assert_eq!(
        problems(&also("tls", twice)),
        ["tls.classical_hosts[2] is in the list twice"]
    );
    load_text(&also("tls", "classical_hosts = []"));
}

#[test]
fn proxy_error_does_not_echo_the_value() {
    for bad in [
        "user@host:3128",
        "user:hunter2@host:3128",
        "http://host:3128",
        "host",
        "host:0",
        "host:3128/",
        "",
    ] {
        let got = problems(&also("tls", &format!("proxy = \"{bad}\"")));
        assert_eq!(
            got,
            ["tls.proxy must be host:port, without a scheme, a path or credentials"],
            "{bad}"
        );
    }
    let config = load_text(&also("tls", "proxy = \"[2001:db8::1]:3128\""));
    assert_eq!(config.tls.proxy, Some((String::from("2001:db8::1"), 3128)));
}

#[test]
fn nat64_prefixes_are_canonical() {
    for bad in [
        "64:ff9b::",
        "64:ff9b::/95",
        "64:ff9b::/096",
        "64:ff9b::1/96",
        "64:FF9B::/96",
        "0064:ff9b::/96",
        "192.0.2.0/32",
        "",
    ] {
        let got = problems(&also("egress", &format!("nat64_prefixes = [\"{bad}\"]")));
        assert!(
            got.len() == 1 && got[0].starts_with("egress.nat64_prefixes[0] must"),
            "{bad}: {got:?}"
        );
    }
    let twice = "nat64_prefixes = [\"64:ff9b::/96\", \"64:ff9b::/96\"]";
    assert_eq!(
        problems(&also("egress", twice)),
        ["egress.nat64_prefixes[1] is in the list twice"]
    );
}

/// All problems at once, not the first.
#[test]
fn every_problem_is_reported() {
    let got = problems("work = \"w\"\nx = 1\n[images]\ncache_budget = -1\n");
    assert_eq!(got.len(), 7, "{got:?}");
}

fn file(scratch: &Scratch, text: &[u8]) -> PathBuf {
    let path = scratch.path().join("boneli.toml");
    fs::write(&path, text).expect("write");
    chmod(&path, 0o600);
    path
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn refused(path: &Path) -> String {
    load(path).expect_err("refused").to_string()
}

#[test]
fn config_size_cap_is_inclusive() {
    let scratch = Scratch::new();
    let mut text = format!("{LEAST}#");
    text.push_str(&"x".repeat(MAX_CONFIG_BYTES - text.len()));
    assert_eq!(text.len(), 1_048_576);
    load(&file(&scratch, text.as_bytes())).expect("the cap itself");
    // Refused before parsing: what follows the cap is no TOML either.
    text.push('\n');
    text.push_str("= = =");
    let why = refused(&file(&scratch, text.as_bytes()));
    assert!(why.contains("larger than 1048576 bytes"), "{why}");
}

#[test]
fn config_owner_and_mode_rules() {
    for (owner, mode, ok) in [
        (1000, 0o100_600, true),
        (0, 0o100_644, true),
        (1000, 0o100_444, true),
        (1001, 0o100_600, false),
        (65_534, 0o100_600, false),
        (1000, 0o100_620, false),
        (1000, 0o100_602, false),
        (0, 0o100_664, false),
    ] {
        assert_eq!(
            writer_problem(owner, mode, 1000).is_none(),
            ok,
            "{owner} {mode:o}"
        );
    }
    let scratch = Scratch::new();
    let path = file(&scratch, LEAST.as_bytes());
    load(&path).expect("0600");
    for mode in [0o620, 0o602] {
        chmod(&path, mode);
        assert!(refused(&path).contains("group or others"), "{mode:o}");
    }
    chmod(&path, 0o600);
    let dir = scratch.path().join("dir");
    fs::create_dir(&dir).expect("mkdir");
    let link = scratch.path().join("link");
    symlink(&path, &link).expect("symlink");
    let socket = scratch.path().join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    for (path, want) in [
        (dir.as_path(), "a directory"),
        (&link, "a symlink"),
        (&socket, "a socket"),
        (Path::new("/dev/null"), "a device"),
        (Path::new("/"), "names no file"),
        (Path::new(""), "names no file"),
        (&scratch.path().join("gone"), "No such file"),
    ] {
        let why = refused(path);
        assert!(why.contains(want), "{}: {why}", path.display());
    }
}

/// The directory counts where it really is: a link to it is followed, and
/// one that others may write is refused also through a safe link.
#[test]
fn config_in_a_writable_directory_is_refused() {
    let scratch = Scratch::new();
    let path = file(&scratch, LEAST.as_bytes());
    let other = Scratch::new();
    let link = other.path().join("link");
    symlink(scratch.path(), &link).expect("symlink");
    load(&link.join("boneli.toml")).expect("through a link");
    for mode in [0o770, 0o707] {
        chmod(scratch.path(), mode);
        for path in [&path, &link.join("boneli.toml")] {
            let why = refused(path);
            assert!(why.contains("its directory"), "{mode:o}: {why}");
        }
    }
    chmod(scratch.path(), 0o700);
}

/// `docs/cli.md` has a row for every key.
#[test]
fn every_key_is_documented() {
    let docs = docs();
    for key in [
        "work",
        "store.root",
        "images.root",
        "images.cache_budget",
        "images.registries",
        "images.default_registry",
        "images.registries[].name",
        "images.registries[].api",
        "images.registries[].token_hosts",
        "images.registries[].redirect_suffixes",
        "images.registries[].redirect_hosts",
        "images.signatures.default",
        "images.signatures.default_trust",
        "images.signatures.agent_exemptions",
        "images.signatures.rules[].registry",
        "images.signatures.rules[].repository",
        "images.signatures.rules[].repository_prefix",
        "images.signatures.rules[].requirement",
        "images.signatures.rules[].trust",
        "images.signatures.trusts[].name",
        "images.signatures.trusts[].keys",
        "images.signatures.trusts[].root",
        "images.signatures.trusts[].predicate_types",
        "images.signatures.trusts[].no_log",
        "images.signatures.trusts[].identities[].issuer",
        "images.signatures.trusts[].identities[].email",
        "images.signatures.trusts[].identities[].uri",
        "images.signatures.trusts[].identities[].uri_prefix",
        "images.signatures.trusts[].claims.builder_id",
        "images.signatures.trusts[].claims.repository",
        "images.signatures.trusts[].claims.ref",
        "images.signatures.trusts[].claims.materials",
        "images.signatures.trusts[].certificate_claims.repository",
        "images.signatures.trusts[].certificate_claims.ref",
        "images.signatures.trusts[].certificate_claims.repository_id",
        "images.signatures.trusts[].certificate_claims.workflow_path",
        "images.signatures.trusts[].certificate_claims.triggers",
        "images.signatures.trusts[].certificate_claims.statement_agreement",
        "sandbox.adapter",
        "sandbox.linux.shim",
        "sandbox.linux.layer_disk_budget",
        "sandbox.linux.total_layer_disk_budget",
        "tls.classical_hosts",
        "tls.proxy",
        "egress.binary",
        "egress.nat64_prefixes",
        "trust.base",
        "agent.claude_code.binary",
        "agent.claude_code.token_file",
        "agent.claude_code.playbooks",
        "agent.claude_code.model",
        "agent.claude_code.max_turns",
        "agent.claude_code.max_job_cost_micro_usd",
        "agent.claude_code.proxy_port",
        "agent.claude_code.limits.<job>.wall_ms",
        "agent.claude_code.limits.<job>.output_bytes",
        "replica.user",
        "trust.sigstore.initial_root",
        "trust.sigstore.pin",
        "trust.github.initial_root",
        "trust.github.pin",
        "debug.budget.cost_micro_usd",
        "debug.budget.duration_ms",
        "debug.patch.max_changed_files",
        "debug.patch.max_changed_lines",
        "debug.patch.max_changed_bytes",
        "forge.github.client_id",
        "forge.github.installation_id",
        "forge.github.key_file",
        "forge.github.repository",
        "forge.github.commit_name",
        "forge.github.commit_email",
        "forge.github.base_branch",
        "replica.agent.egress",
        "replica.agent.images",
        "replica.agent.images[].image",
        "replica.agent.images[].digest",
        "replica.agent.max_pod.<limit>",
        "replica.agent.max_command.wall_ms",
        "replica.agent.max_command.output_bytes",
        "env_builder.attempts",
        "env_builder.cost_micro_usd",
        "env_builder.duration_ms",
        "env_builder.job.model",
        "env_builder.job.max_turns",
        "env_builder.job.max_job_cost_micro_usd",
        "env_builder.job.wall_ms",
        "env_builder.job.output_bytes",
        "env_builder.pod.image",
        "env_builder.pod.digest",
        "env_builder.pod.user",
        "env_builder.pod.<limit>",
    ] {
        assert!(docs.contains(&format!("| `{key}` |")), "{key}");
    }
    for (key, _) in override_keys(&mut HostOverrides::default()) {
        let row = format!("| `sandbox.linux.overrides.{key}` |");
        assert!(docs.contains(&row), "{key}");
    }
}

pub(super) fn docs() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli.md");
    fs::read_to_string(path).expect("docs/cli.md")
}

/// The example of `docs/cli.md` loads.
#[test]
fn documented_example_loads() {
    let docs = docs();
    let example = docs
        .split("```toml\n")
        .nth(1)
        .and_then(|t| t.split("```").next())
        .expect("an example");
    let config = load_text(example);
    let trust = config.trust.expect("the example has [trust]");
    assert!(ROOTS.iter().all(|r| trust.root(*r).is_some()));
}

/// The example of `docs/cli.md`'s "The onboarding policy" loads, and is
/// the live acceptance's policy.
#[test]
fn documented_onboarding_example_loads() {
    let docs = docs();
    let section = docs
        .split("## The onboarding policy")
        .nth(1)
        .and_then(|t| t.split("\n## ").next())
        .expect("the section");
    let example = section
        .split("```toml\n")
        .nth(1)
        .and_then(|t| t.split("```").next())
        .expect("an example");
    let config = load_text(&format!("{LEAST}{example}"));
    let policy = config.load_policy();
    assert_eq!(policy.images().len(), 2);
    assert_eq!(policy.agent_egress().len(), 3);
    assert_eq!(policy.max_pod().memory_bytes, 12 << 30);
    let builder = config.env_builder.expect("[env_builder]");
    assert_eq!(builder.budget.attempts, 16);
    assert_eq!(builder.job.model, "sonnet");
    let built = config
        .images
        .policy
        .build(None, Some(policy.images()))
        .expect("pinned under the default exemption");
    assert!(built.pinned_agent_images_only());
}

/// A pin of the right form.
const PIN: &str = "27aea7e372aa7864065174f0661784fcf8b0e28b1dbfebeada31a0f1fb19167f";

/// `[trust]` with `base` and the root tables `roots` (whole TOML lines).
fn trusted(roots: &str) -> String {
    format!("{LEAST}[trust]\nbase = \"/t\"\n{roots}")
}

#[test]
fn trust_keys_are_read() {
    let root =
        |name: &str| format!("[trust.{name}]\ninitial_root = \"/r/{name}\"\npin = \"{PIN}\"\n");
    let config = load_text(&trusted(&format!("{}{}", root("sigstore"), root("github"))));
    let trust = config.trust.expect("trust");
    assert_eq!(trust.base, Path::new("/t"));
    for name in ROOTS {
        let keys = trust.root(name).expect("configured");
        assert_eq!(keys.initial_root, Path::new("/r").join(name.name()));
        assert_eq!(keys.pin, PIN);
        assert_eq!(trust.dir(name), Path::new("/t").join(name.name()));
    }
    let only = load_text(&trusted(&root("github"))).trust.expect("trust");
    assert_eq!(only.sigstore, None);
    assert!(only.github.is_some());
    // A base alone, and no table at all.
    let bare = load_text(&trusted("")).trust.expect("trust");
    assert_eq!((bare.sigstore, bare.github), (None, None));
    assert_eq!(load_text(LEAST).trust, None);
}

#[test]
fn trust_key_problems() {
    let pinned = |pin: &str| {
        trusted(&format!(
            "[trust.sigstore]\ninitial_root = \"/r\"\npin = \"{pin}\"\n"
        ))
    };
    let bad_pin = "trust.sigstore.pin must be 64 lower-case hex characters, a SHA-256";
    for (text, want) in [
        (
            format!("{LEAST}[trust]\n"),
            "trust.base is missing".to_owned(),
        ),
        (
            trusted("[trust.sigstore]\n"),
            "trust.sigstore.initial_root is missing".to_owned(),
        ),
        (
            trusted("[trust.github]\ninitial_root = \"/r\"\n"),
            "trust.github.pin is missing".to_owned(),
        ),
        (pinned(&PIN.to_uppercase()), bad_pin.to_owned()),
        (pinned(&PIN[1..]), bad_pin.to_owned()),
        (pinned(&format!("{PIN}0")), bad_pin.to_owned()),
        (pinned(&format!("{}g", &PIN[1..])), bad_pin.to_owned()),
        (pinned(""), bad_pin.to_owned()),
        (
            trusted("[trust.sigstore]\ninitial_root = \"r\"\npin = \"x\"\n"),
            "trust.sigstore.initial_root must be an absolute path ('~' is not expanded)".to_owned(),
        ),
        (
            trusted("[trust.Sigstore]\n"),
            "trust.Sigstore is no key this program knows".to_owned(),
        ),
        (
            trusted("mirror = \"x\"\n"),
            "trust.mirror is no key this program knows".to_owned(),
        ),
        (
            trusted(&format!(
                "[trust.github]\ninitial_root = \"/r\"\npin = \"{PIN}\"\nrepository = \"x\"\n"
            )),
            "trust.github.repository is no key this program knows".to_owned(),
        ),
        (
            format!("trust = 1\n{LEAST}"),
            "trust must be a table, it is an integer".to_owned(),
        ),
    ] {
        let got = problems(&text);
        assert!(got.contains(&want), "{text}\n{got:?}");
    }
    // The pin's problem does not echo it.
    let got = problems(&pinned("not-a-pin"));
    assert!(got.iter().all(|p| !p.contains("not-a-pin")), "{got:?}");
}

/// `trust.base` is a directory of its own like the others: a root's remedy
/// removes its `tuf/`, which must not reach into `work` or a store.
#[test]
fn trust_base_is_apart() {
    let with_base = |work: &str, base: &str| {
        trusted("")
            .replacen("\"/w\"", &format!("\"{work}\""), 1)
            .replacen("\"/t\"", &format!("\"{base}\""), 1)
    };
    let also = ", also with symlinks resolved and through bind mounts";
    for (work, base, want) in [
        ("/a", "/a", "trust.base must not be the directory of work"),
        ("/a", "/a/t", "trust.base must not lie inside work"),
        ("/a/w", "/a", "work must not lie inside trust.base"),
    ] {
        assert_eq!(
            problems(&with_base(work, base)),
            [format!("{want}{also}")],
            "{work} {base}"
        );
    }
    let got = problems(&with_base("/w", "/i/t"));
    assert_eq!(
        got,
        [format!("trust.base must not lie inside images.root{also}")]
    );
    load_text(&with_base("/a/w", "/a/t"));
}

/// A directory whose place cannot be told, because the mount table has no
/// line for its mount or cannot be read, is refused, never let through
/// as apart.
#[test]
fn an_unknown_place_is_refused() {
    use crate::places::tests::TABLE_OVERRIDE;
    let at = |table: &[u8]| {
        TABLE_OVERRIDE.with(|t| *t.borrow_mut() = Some(table.to_vec()));
        let got = problems(LEAST);
        TABLE_OVERRIDE.with(|t| *t.borrow_mut() = None);
        got
    };
    for table in [
        &b""[..],
        b"4294967295 1 0:1 / /elsewhere rw - t t rw\n",
        b"not a table\n",
    ] {
        let got = at(table);
        assert_eq!(got.len(), 3, "{got:?}");
        for (problem, key) in got.iter().zip(["work", "store.root", "images.root"]) {
            let want = format!("{key} cannot be compared with the other directories: ");
            assert!(problem.starts_with(&want), "{problem}");
        }
    }
    // This process's own table tells them.
    load_text(LEAST);
}

/// The trust directories `<base>/sigstore` and `<base>/github` are kept
/// apart from `work` and the stores like `trust.base` itself (ADR-095, D5):
/// a symlink at either leads a root's `lock` and `tuf/`, and its remedy,
/// wherever it points. They may lie in `trust.base`, which is their place.
#[test]
fn trust_directories_are_apart_from_the_others() {
    let scratch = Scratch::new();
    let at = |p: &str| scratch.path().join(p).to_str().expect("UTF-8").to_owned();
    fs::create_dir_all(scratch.path().join("w/p-999999-1")).expect("mkdir");
    fs::create_dir_all(scratch.path().join("s")).expect("mkdir");
    fs::create_dir_all(scratch.path().join("t")).expect("mkdir");
    let text = || {
        format!(
            "{}[trust]\nbase = \"{}\"\n",
            dirs(&at("w"), &at("s"), &at("i")),
            at("t")
        )
    };
    let also = ", also with symlinks resolved and through bind mounts";
    load_text(&text());
    symlink(
        scratch.path().join("w/p-999999-1"),
        scratch.path().join("t/sigstore"),
    )
    .expect("symlink");
    assert_eq!(
        problems(&text()),
        [format!(
            "trust.base/sigstore must not lie inside work{also}"
        )]
    );
    fs::remove_file(scratch.path().join("t/sigstore")).expect("rm");
    symlink(scratch.path().join("s"), scratch.path().join("t/github")).expect("symlink");
    assert_eq!(
        problems(&text()),
        [format!(
            "trust.base/github must not be the directory of store.root{also}"
        )]
    );
    fs::remove_file(scratch.path().join("t/github")).expect("rm");
    // Real directories in the base, and a link that leads beside them.
    fs::create_dir_all(scratch.path().join("t/sigstore/tuf")).expect("mkdir");
    fs::create_dir_all(scratch.path().join("elsewhere")).expect("mkdir");
    symlink(
        scratch.path().join("elsewhere"),
        scratch.path().join("t/github"),
    )
    .expect("symlink");
    load_text(&text());
}

/// Each root's `tuf/` and `lock` are kept apart from `work` and the stores
/// as well (review of #346): the trust directory is, but what is inside it
/// may still lead into a store, where the refresh's `.tmp-` sweep and the
/// remedy would then remove what the store holds. A problem the trust
/// directory already reports is not said again of its `tuf/` or `lock`.
#[test]
fn trust_state_is_apart_from_the_others() {
    let scratch = Scratch::new();
    let path = |p: &str| scratch.path().join(p);
    let at = |p: &str| path(p).to_str().expect("UTF-8").to_owned();
    for dir in ["w/p-999999-1", "s/evidence", "t/sigstore", "t/github", "x"] {
        fs::create_dir_all(path(dir)).expect("mkdir");
    }
    fs::write(path("s/lock"), b"").expect("write");
    let text = |images: &str| {
        format!(
            "{}[trust]\nbase = \"{}\"\n",
            dirs(&at("w"), &at("s"), &at(images)),
            at("t")
        )
    };
    let also = ", also with symlinks resolved and through bind mounts";
    load_text(&text("i"));
    for (link, to, images, want) in [
        (
            "t/sigstore/tuf",
            "s/evidence",
            "i",
            "trust.base/sigstore/tuf must not lie inside store.root",
        ),
        (
            "t/github/tuf",
            "w",
            "i",
            "trust.base/github/tuf must not be the directory of work",
        ),
        (
            "t/github/lock",
            "s/lock",
            "i",
            "trust.base/github/lock must not lie inside store.root",
        ),
        (
            "t/sigstore/tuf",
            "x",
            "x/i",
            "images.root must not lie inside trust.base/sigstore/tuf",
        ),
    ] {
        symlink(path(to), path(link)).expect("symlink");
        assert_eq!(problems(&text(images)), [format!("{want}{also}")], "{link}");
        fs::remove_file(path(link)).expect("rm");
    }
    // Said once, of the trust directory.
    fs::remove_dir(path("t/sigstore")).expect("rmdir");
    symlink(path("w/p-999999-1"), path("t/sigstore")).expect("symlink");
    assert_eq!(
        problems(&text("i")),
        [format!(
            "trust.base/sigstore must not lie inside work{also}"
        )]
    );
}

/// What lies in `trust.base` is each root's trust directory with its
/// `tuf/` and `lock`, every root's, each enclosing entry first.
#[test]
fn trust_entries_cover_every_root() {
    let mut want = Vec::new();
    for root in ROOTS {
        let name = root.name();
        for below in [
            name.to_owned(),
            format!("{name}/tuf"),
            format!("{name}/lock"),
        ] {
            want.push((format!("{TRUST_BASE}/{below}"), below));
        }
    }
    let got: Vec<_> = TRUST_ENTRIES
        .iter()
        .map(|(key, below)| ((*key).to_owned(), (*below).to_owned()))
        .collect();
    assert_eq!(got, want);
}

/// Every key of `[agent.claude_code]` but `proxy_port`, as a demo would
/// write them (ADR-106, D2).
pub(crate) const AGENT_KEYS: &str = "binary = \"/opt/claude\"\n\
token_file = \"/run/user/1000/token\"\n\
playbooks = \"/p\"\n\
model = \"haiku\"\n\
max_turns = 10\n\
max_job_cost_micro_usd = 250000\n\
[agent.claude_code.limits.triage]\nwall_ms = 600000\noutput_bytes = 16777216\n\
[agent.claude_code.limits.reproduction]\nwall_ms = 600001\noutput_bytes = 16777217\n\
[agent.claude_code.limits.root_cause]\nwall_ms = 600002\noutput_bytes = 16777218\n\
[agent.claude_code.limits.fix]\nwall_ms = 600003\noutput_bytes = 16777219\n";

/// `AGENT_KEYS` without the line or table that starts with `drop`.
fn agent_without(drop: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in AGENT_KEYS.lines() {
        if line.starts_with('[') {
            skipping = line == drop;
        } else if !skipping && line.starts_with(drop) && !drop.starts_with('[') {
            continue;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[test]
fn agent_keys_are_read() {
    let config = load_text(&also("agent.claude_code", AGENT_KEYS));
    let cc = config.claude_code.expect("[agent.claude_code]");
    assert_eq!(cc.binary, Path::new("/opt/claude"));
    assert_eq!(cc.token_file, Path::new("/run/user/1000/token"));
    assert_eq!(cc.playbooks, Path::new("/p"));
    assert_eq!(cc.model, "haiku");
    assert_eq!(cc.max_turns, 10);
    assert_eq!(cc.max_job_cost_micro_usd, 250_000);
    assert_eq!(cc.proxy_port, DEFAULT_PROXY_PORT);
    let limits = [
        cc.limits.triage,
        cc.limits.reproduction,
        cc.limits.root_cause,
        cc.limits.fix,
    ];
    for (n, limits) in (0u64..).zip(limits) {
        assert_eq!(limits.wall_ms, 600_000 + n);
        assert_eq!(limits.output_bytes, 16_777_216 + n);
    }
    let port = load_text(&also(
        "agent.claude_code",
        &format!("proxy_port = 61001\n{AGENT_KEYS}"),
    ));
    assert_eq!(port.claude_code.expect("table").proxy_port, 61_001);
    // An `[agent]` table without `claude_code` configures nothing.
    assert_eq!(load_text(&also("agent", "")).claude_code, None);
}

/// The plan's edge case: no key of `[agent.claude_code]` has a default
/// but `proxy_port`; each missing one is named (ADR-053 D10 left the
/// values to #32).
#[test]
fn agent_keys_have_no_defaults() {
    for key in [
        "binary",
        "token_file",
        "playbooks",
        "model",
        "max_turns",
        "max_job_cost_micro_usd",
    ] {
        let got = problems(&also("agent.claude_code", &agent_without(key)));
        assert_eq!(
            got,
            [format!("agent.claude_code.{key} is missing")],
            "{key}"
        );
    }
    for job in ["triage", "reproduction", "root_cause", "fix"] {
        let table = format!("[agent.claude_code.limits.{job}]");
        let got = problems(&also("agent.claude_code", &agent_without(&table)));
        assert_eq!(
            got,
            [
                format!("agent.claude_code.limits.{job}.wall_ms is missing"),
                format!("agent.claude_code.limits.{job}.output_bytes is missing"),
            ],
            "{job}"
        );
    }
    let empty = problems(&also("agent.claude_code", ""));
    assert_eq!(empty.len(), 6 + 8, "{empty:?}");
}

#[test]
fn agent_key_rules() {
    let refused = |line: &str, want: &str| {
        let got = problems(&also("agent.claude_code", &format!("{line}\n{AGENT_KEYS}")));
        assert_eq!(got.len(), 1, "{line}: {got:?}");
        assert!(got[0].starts_with(want), "{line}: {got:?}");
    };
    let replaced = |key: &str, line: &str, want: &str| {
        let text = format!("{line}\n{}", agent_without(key));
        let got = problems(&also("agent.claude_code", &text));
        assert_eq!(got.len(), 1, "{line}: {got:?}");
        assert!(got[0].starts_with(want), "{line}: {got:?}");
    };
    replaced(
        "playbooks",
        "playbooks = \"p\"",
        "agent.claude_code.playbooks must be an absolute",
    );
    replaced(
        "binary",
        "binary = \"claude\"",
        "agent.claude_code.binary must be an absolute",
    );
    replaced(
        "token_file",
        "token_file = \"~/t\"",
        "agent.claude_code.token_file must be an absolute",
    );
    for model in ["", "-x", "has space", "\\u00e9"] {
        replaced(
            "model",
            &format!("model = \"{model}\""),
            "agent.claude_code.model must be",
        );
    }
    replaced(
        "model",
        &format!("model = \"{}\"", "m".repeat(129)),
        "agent.claude_code.model must be",
    );
    replaced(
        "max_turns",
        "max_turns = 0",
        "agent.claude_code.max_turns must be",
    );
    replaced(
        "max_turns",
        "max_turns = 4294967296",
        "agent.claude_code.max_turns must be",
    );
    replaced(
        "max_job_cost_micro_usd",
        "max_job_cost_micro_usd = 0",
        "agent.claude_code.max_job_cost_micro_usd must be",
    );
    refused("proxy_port = 60999", "agent.claude_code.proxy_port must be");
    refused("proxy_port = 65536", "agent.claude_code.proxy_port must be");
    refused(
        "model2 = 1",
        "agent.claude_code.model2 is no key this program knows",
    );
    let zero = AGENT_KEYS.replace("wall_ms = 600002", "wall_ms = 0");
    let got = problems(&also("agent.claude_code", &zero));
    assert_eq!(
        got,
        ["agent.claude_code.limits.root_cause.wall_ms must be larger than 0"]
    );
    let zero = AGENT_KEYS.replace("output_bytes = 16777219", "output_bytes = 0");
    let got = problems(&also("agent.claude_code", &zero));
    assert_eq!(
        got,
        ["agent.claude_code.limits.fix.output_bytes must be larger than 0"]
    );
    let other = problems(&also("agent", "codex = 1"));
    assert_eq!(other, ["agent.codex is no key this program knows"]);
    let typed = problems(&format!("agent = 1\n{LEAST}"));
    assert_eq!(typed, ["agent must be a table, it is an integer"]);
}

/// The plan's edge case: `[replica] user` is 999 by default, the user of
/// the `postgres` images the shipped replicas pin, and 0 is refused.
#[test]
fn replica_user_default_and_zero() {
    assert_eq!(load_text(LEAST).replica_user, DEFAULT_REPLICA_USER);
    assert_eq!(DEFAULT_REPLICA_USER, 999);
    assert_eq!(
        load_text(&also("replica", "user = 1000")).replica_user,
        1000
    );
    assert_eq!(
        problems(&also("replica", "user = 0")),
        ["replica.user must not be 0: initdb refuses root"]
    );
    assert_eq!(
        problems(&also("replica", "user = -1"))[0],
        "replica.user must be a uid from 1 to 4294967294"
    );
    assert_eq!(
        problems(&also("replica", "user = 4294967295"))[0],
        "replica.user must be a uid from 1 to 4294967294"
    );
    assert_eq!(
        problems(&also("replica", "users = 1")),
        ["replica.users is no key this program knows"]
    );
}

/// `[debug]` with the budget alone, as the least a debug run needs.
pub(crate) const DEBUG_KEYS: &str = "[debug.budget]\n\
cost_micro_usd = 1000000\n\
duration_ms = 9200000\n";

/// [`LEAST`] with [`DEBUG_KEYS`] and `extra` lines in `[debug.patch]`
/// (none when `extra` is `None`).
fn debugged(budget: &str, patch: Option<&str>) -> String {
    let mut text = format!("{LEAST}[debug]\n[debug.budget]\n{budget}\n");
    if let Some(patch) = patch {
        text.push_str(&format!("[debug.patch]\n{patch}\n"));
    }
    text
}

/// The budget lines of [`DEBUG_KEYS`].
const BUDGET: &str = "cost_micro_usd = 1000000\nduration_ms = 9200000";

/// The plan's edge cases: the file limit runs from 1 to the codec's bound
/// of 324 (ADR-081 D5), the line and byte limits from 1 to
/// 4,294,967,295; each absent one is the policy's default.
#[test]
fn patch_limits_keys() {
    let limits = |patch: Option<&str>| {
        load_text(&debugged(BUDGET, patch))
            .debug
            .expect("[debug]")
            .patch_limits
    };
    assert_eq!(limits(None), PatchLimits::DEFAULT);
    assert_eq!(limits(Some("")), PatchLimits::DEFAULT);
    assert_eq!(PatchLimits::DEFAULT.max_changed_files.get(), 25);
    assert_eq!(PatchLimits::DEFAULT.max_changed_lines.get(), 1_000);
    assert_eq!(PatchLimits::DEFAULT.max_changed_bytes.get(), 42_000);

    assert_eq!(MAX_PATCH_FILES, 324);
    let files = limits(Some("max_changed_files = 324"));
    assert_eq!(files.max_changed_files.get(), 324);
    assert_eq!(
        files.max_changed_lines,
        PatchLimits::DEFAULT.max_changed_lines
    );
    assert_eq!(
        files.max_changed_bytes,
        PatchLimits::DEFAULT.max_changed_bytes
    );
    assert_eq!(
        limits(Some("max_changed_files = 1"))
            .max_changed_files
            .get(),
        1
    );
    for value in ["325", "0", "-1", "4294967296"] {
        assert_eq!(
            problems(&debugged(
                BUDGET,
                Some(&format!("max_changed_files = {value}"))
            )),
            ["debug.patch.max_changed_files must be an integer from 1 to 324"],
            "{value}"
        );
    }

    for key in ["max_changed_lines", "max_changed_bytes"] {
        let max = limits(Some(&format!("{key} = 4294967295")));
        let got = if key == "max_changed_lines" {
            max.max_changed_lines
        } else {
            max.max_changed_bytes
        };
        assert_eq!(got.get(), u32::MAX, "{key}");
        for value in ["0", "-1", "4294967296"] {
            assert_eq!(
                problems(&debugged(BUDGET, Some(&format!("{key} = {value}")))),
                [format!(
                    "debug.patch.{key} must be an integer from 1 to 4294967295"
                )],
                "{key} = {value}"
            );
        }
    }
    let all = limits(Some(
        "max_changed_files = 26\nmax_changed_lines = 2\nmax_changed_bytes = 3",
    ));
    assert_eq!(
        (
            all.max_changed_files.get(),
            all.max_changed_lines.get(),
            all.max_changed_bytes.get()
        ),
        (26, 2, 3)
    );
    assert_eq!(
        problems(&debugged(BUDGET, Some("max_changed_files = \"25\""))),
        ["debug.patch.max_changed_files must be an integer, it is a string"]
    );
}

/// The plan's edge cases: both budget keys are required, at least 1, and
/// have no default (#338, decision 3); the largest TOML integer passes.
#[test]
fn budget_keys() {
    let budget = |lines: &str| {
        load_text(&debugged(lines, None))
            .debug
            .expect("[debug]")
            .budget
    };
    assert_eq!(
        budget(BUDGET),
        Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 9_200_000
        }
    );
    assert_eq!(
        budget("cost_micro_usd = 1\nduration_ms = 1"),
        Budget {
            cost_micro_usd: 1,
            duration_ms: 1
        }
    );
    let max = "cost_micro_usd = 9223372036854775807\nduration_ms = 9223372036854775807";
    assert_eq!(
        budget(max),
        Budget {
            cost_micro_usd: 9_223_372_036_854_775_807,
            duration_ms: 9_223_372_036_854_775_807
        }
    );
    // `[debug]` may be left implicit by its subtable.
    assert_eq!(
        load_text(&debugged(BUDGET, None)).debug,
        load_text(&format!("{LEAST}{DEBUG_KEYS}")).debug
    );

    for key in ["cost_micro_usd", "duration_ms"] {
        let other = if key == "cost_micro_usd" {
            "duration_ms = 1"
        } else {
            "cost_micro_usd = 1"
        };
        assert_eq!(
            problems(&debugged(other, None)),
            [format!("debug.budget.{key} is missing")],
            "{key}"
        );
        for value in ["0", "-1", "-9223372036854775808"] {
            assert_eq!(
                problems(&debugged(&format!("{other}\n{key} = {value}"), None)),
                [format!(
                    "debug.budget.{key} must be an integer from 1 to 9223372036854775807"
                )],
                "{key} = {value}"
            );
        }
        assert_eq!(
            problems(&debugged(&format!("{other}\n{key} = \"1\""), None)),
            [format!(
                "debug.budget.{key} must be an integer, it is a string"
            )],
            "{key}"
        );
        // ADR-011's TOML has no floats: the parser refuses the file and
        // says where, before any key is read.
        let float = problems(&debugged(&format!("{other}\n{key} = 1.5"), None));
        assert_eq!(float.len(), 1, "{float:?}");
        assert!(
            float[0].starts_with("it is no TOML this program reads"),
            "{float:?}"
        );
    }
    // A `[debug]` without its budget names both keys.
    assert_eq!(
        problems(&format!("{LEAST}[debug]\n")),
        [
            "debug.budget.cost_micro_usd is missing",
            "debug.budget.duration_ms is missing"
        ]
    );
    // Without `[debug]` nothing is read and nothing is missing.
    assert_eq!(load_text(LEAST).debug, None);
}

/// Every key of `[forge.github]`, as the forge's live test repository
/// would be configured.
pub(crate) const FORGE_KEYS: &str = "client_id = \"Iv23liExample0000000\"\n\
installation_id = 12345678\n\
key_file = \"/etc/boneli/app.pem\"\n\
repository = \"owner/name\"\n\
commit_name = \"boneli\"\n\
commit_email = \"boneli@example.com\"\n";

/// The plan's edge cases: every key of `[forge.github]` goes through the
/// forge's own constructor, and every problem is named by its key, all
/// at once, never with its value.
#[test]
fn forge_keys() {
    let forged = |keys: &str| format!("{LEAST}[forge.github]\n{keys}");
    let forge = load_text(&forged(FORGE_KEYS))
        .forge
        .expect("[forge.github]");
    assert_eq!(
        forge.client_id,
        ClientId::parse("Iv23liExample0000000").expect("an id")
    );
    assert_eq!(forge.installation_id.get(), 12_345_678);
    assert_eq!(forge.key_file, Path::new("/etc/boneli/app.pem"));
    assert_eq!(
        forge.repository,
        GitHubRepository::parse("owner/name").expect("a repository")
    );
    assert_eq!(forge.commit_name, "boneli");
    assert_eq!(forge.commit_email, "boneli@example.com");
    assert_eq!(forge.base_branch, None);
    let branch = load_text(&forged(&format!(
        "{FORGE_KEYS}base_branch = \"boneli/live\""
    )));
    assert_eq!(
        branch.forge.expect("[forge.github]").base_branch.as_deref(),
        Some("boneli/live")
    );
    // Without `[forge.github]`, or with an empty `[forge]`, no forge.
    assert_eq!(load_text(LEAST).forge, None);
    assert_eq!(load_text(&format!("{LEAST}[forge]\n")).forge, None);

    // Each key required, named when missing.
    for key in [
        "client_id",
        "installation_id",
        "key_file",
        "repository",
        "commit_name",
        "commit_email",
    ] {
        let kept: String = FORGE_KEYS
            .lines()
            .filter(|l| !l.starts_with(key))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(
            problems(&forged(&kept)),
            [format!("forge.github.{key} is missing")],
            "{key}"
        );
    }

    let replaced = |key: &str, value: &str| {
        let line = FORGE_KEYS
            .lines()
            .find(|l| l.starts_with(key))
            .map(str::to_owned)
            .unwrap_or_default();
        let keys = if line.is_empty() {
            format!("{FORGE_KEYS}{key} = {value}\n")
        } else {
            FORGE_KEYS.replace(&line, &format!("{key} = {value}"))
        };
        problems(&forged(&keys))
    };
    let one = |key: &str, value: &str, want: &str| {
        let got = replaced(key, value);
        assert_eq!(got.len(), 1, "{key} = {value}: {got:?}");
        assert!(
            got[0].starts_with(&format!("forge.github.{key} {want}")),
            "{key} = {value}: {got:?}"
        );
    };
    one("installation_id", "0", "must be an integer from 1 to");
    one("installation_id", "-1", "must be an integer from 1 to");
    one(
        "installation_id",
        "\"1\"",
        "must be an integer, it is a string",
    );
    one("client_id", "\"\"", "must be");
    one("client_id", "\"Iv23 li\"", "must be");
    one("client_id", &format!("\"{}\"", "a".repeat(65)), "must be");
    for repository in ["owner", "owner/name/x", "-owner/x", "owner/", "own er/x"] {
        one("repository", &format!("\"{repository}\""), "must be");
    }
    one("key_file", "\"app.pem\"", "must be an absolute path");
    one("key_file", "\"~/app.pem\"", "must be an absolute path");
    one("commit_name", "\"bo\\neli\"", "must be");
    one("commit_name", "\"bo<neli\"", "must be");
    one("commit_name", "\" \"", "must be");
    one("commit_email", "\"bo>neli@example.com\"", "must be");
    one("commit_email", "\"boneli\"", "must be");
    for branch in ["a b", "a~1", ""] {
        one(
            "base_branch",
            &format!("\"{branch}\""),
            "must be a branch name git accepts",
        );
    }

    // All of them in one file: each named, none echoed.
    let all = "client_id = \"Iv23 li\"\n\
installation_id = 0\n\
key_file = \"app.pem\"\n\
repository = \"own er/x\"\n\
commit_name = \"bo<neli\"\n\
commit_email = \"bo>neli@example.com\"\n\
base_branch = \"a~1\"\n";
    let got = problems(&forged(all));
    let keys: Vec<_> = got
        .iter()
        .map(|p| p.split(' ').next().unwrap_or_default())
        .collect();
    assert_eq!(
        keys,
        [
            "forge.github.client_id",
            "forge.github.installation_id",
            "forge.github.key_file",
            "forge.github.repository",
            "forge.github.commit_name",
            "forge.github.commit_email",
            "forge.github.base_branch",
        ],
        "{got:?}"
    );
    for value in ["Iv23 li", "own er", "bo<neli", "bo>neli", "a~1"] {
        assert!(got.iter().all(|p| !p.contains(value)), "{value}: {got:?}");
    }
}

/// The plan's edge cases: another forge, and a key of `[debug]` or
/// `[debug.patch]` this version does not have, are each named.
#[test]
fn unknown_debug_and_forge_keys() {
    for (text, want) in [
        (
            format!("{LEAST}[forge.gitlab]\nurl = \"x\"\n"),
            "forge.gitlab",
        ),
        (format!("{LEAST}[forge]\ngithub2 = 1\n"), "forge.github2"),
        (
            format!("{LEAST}[forge.github]\n{FORGE_KEYS}app_id = 1\n"),
            "forge.github.app_id",
        ),
        (
            format!("{LEAST}[debug]\nbudget_usd = 1\n{DEBUG_KEYS}"),
            "debug.budget_usd",
        ),
        (
            debugged(BUDGET, Some("max_files = 1")),
            "debug.patch.max_files",
        ),
        (
            debugged(&format!("{BUDGET}\ncost_usd = 1"), None),
            "debug.budget.cost_usd",
        ),
    ] {
        assert_eq!(
            problems(&text),
            [format!("{want} is no key this program knows")],
            "{text}"
        );
    }
    for (text, want) in [
        (
            format!("debug = 1\n{LEAST}"),
            "debug must be a table, it is an integer",
        ),
        (
            format!("forge = 1\n{LEAST}"),
            "forge must be a table, it is an integer",
        ),
        (
            format!("{LEAST}[forge]\ngithub = 1\n"),
            "forge.github must be a table, it is an integer",
        ),
    ] {
        assert_eq!(problems(&text), [want], "{text}");
    }
}

// ---------------------------------------------------------------------
// `[replica.agent]` and `[env_builder]` (ADR-112, D2)
// ---------------------------------------------------------------------

/// A digest of 64 times `c`.
fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

/// `[replica.agent]` with node and postgres, two egress hosts and the
/// acceptance's largest limits.
pub(crate) fn agent_table() -> String {
    format!(
        "[replica.agent]\negress = [\"registry.npmjs.org:443\", \"registry.yarnpkg.com:443\"]\n\
         [[replica.agent.images]]\nimage = \"library/node\"\ndigest = \"{}\"\n\
         [[replica.agent.images]]\nimage = \"library/postgres\"\ndigest = \"{}\"\n\
         [replica.agent.max_pod]\nmemory_bytes = 12884901888\nprocesses = 1024\n\
         cpu_millis = 4000\nworkspace_bytes = 6442450944\nworkspace_inodes = 1000000\n\
         tmp_bytes = 5368709120\nshm_bytes = 67108864\n\
         [replica.agent.max_command]\nwall_ms = 2400000\noutput_bytes = 33554432\n",
        digest('a'),
        digest('b')
    )
}

/// `[env_builder]` with the live acceptance's budget and a pod on node.
pub(crate) fn env_table() -> String {
    format!(
        "[env_builder]\nattempts = 16\ncost_micro_usd = 32000000\nduration_ms = 30000000\n\
         [env_builder.job]\nmodel = \"sonnet\"\nmax_turns = 40\n\
         max_job_cost_micro_usd = 2000000\nwall_ms = 1800000\noutput_bytes = 16777216\n\
         [env_builder.pod]\nimage = \"library/node\"\ndigest = \"{}\"\nuser = 1000\n\
         memory_bytes = 4294967296\nprocesses = 256\ncpu_millis = 2000\n\
         workspace_bytes = 67108864\nworkspace_inodes = 10000\ntmp_bytes = 268435456\n\
         shm_bytes = 67108864\n",
        digest('a')
    )
}

/// [`LEAST`] with both tables.
fn onboarding() -> String {
    format!("{LEAST}{}{}", agent_table(), env_table())
}

/// [`onboarding`] with `from` replaced by `to`, once.
fn onboarding_with(from: &str, to: &str) -> String {
    let text = onboarding();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1)
}

/// The one problem of `text`.
#[track_caller]
fn one_problem(text: &str) -> String {
    let got = problems(text);
    assert_eq!(got.len(), 1, "{got:?}");
    got.into_iter().next().expect("one")
}

/// `[replica.agent]` sets the loader's policy and `[env_builder]` its
/// own keys; without them the policy is the default, which refuses every
/// configuration an agent wrote, and there is no builder.
#[test]
fn agent_and_env_builder_keys_are_read() {
    let config = load_text(&onboarding());
    let images = vec![
        CatalogueImage {
            image: "library/node".into(),
            digest: digest('a'),
        },
        CatalogueImage {
            image: "library/postgres".into(),
            digest: digest('b'),
        },
    ];
    let max_pod = PodLimits {
        memory_bytes: 12_884_901_888,
        processes: 1024,
        cpu_millis: 4000,
        workspace_bytes: 6_442_450_944,
        workspace_inodes: 1_000_000,
        tmp_bytes: 5_368_709_120,
        shm_bytes: 67_108_864,
    };
    let max_command = Limits {
        wall_ms: 2_400_000,
        output_bytes: 33_554_432,
    };
    let want = LoadPolicy::new(
        &["registry.npmjs.org:443", "registry.yarnpkg.com:443"],
        &images,
        max_pod,
        max_command,
    )
    .expect("a policy");
    assert_eq!(config.replica_agent.as_ref(), Some(&want));
    assert_eq!(config.load_policy(), want);
    assert_eq!(
        config.env_builder,
        Some(EnvBuilderKeys {
            budget: BuildBudget {
                attempts: 16,
                budget: Budget {
                    cost_micro_usd: 32_000_000,
                    duration_ms: 30_000_000,
                },
            },
            job: BuilderJob {
                model: "sonnet".into(),
                max_turns: 40,
                max_job_cost_micro_usd: 2_000_000,
                limits: Limits {
                    wall_ms: 1_800_000,
                    output_bytes: 16_777_216,
                },
            },
            pod: BuilderPod {
                image: images[0].clone(),
                user: 1000,
                limits: PodLimits {
                    memory_bytes: 4_294_967_296,
                    processes: 256,
                    cpu_millis: 2000,
                    workspace_bytes: 67_108_864,
                    workspace_inodes: 10_000,
                    tmp_bytes: 268_435_456,
                    shm_bytes: 67_108_864,
                },
            },
        })
    );
    // `[replica]` with only `user` configures no agent policy.
    let plain = load_text(&format!("{LEAST}[replica]\nuser = 999\n"));
    assert_eq!(plain.replica_agent, None);
    assert_eq!(plain.load_policy(), LoadPolicy::default());
    assert_eq!(plain.env_builder, None);
    // `[replica.agent]` without `[env_builder]` is enough for the policy.
    let alone = load_text(&format!("{LEAST}{}", agent_table()));
    assert_eq!(alone.replica_agent, Some(want));
    assert_eq!(alone.env_builder, None);
}

/// Every key of both tables is required: each one left out is named,
/// and nothing else is.
#[test]
fn onboarding_keys_have_no_defaults() {
    let text = onboarding();
    let mut keys = Vec::new();
    let mut table = String::new();
    let mut entries = 0;
    for (index, line) in text.lines().enumerate() {
        if let Some(name) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
            table = format!("{name}[{entries}]");
            entries += 1;
        } else if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            table = name.to_owned();
        } else if let Some((key, _)) = line.split_once(" = ")
            && (table.starts_with("replica.agent") || table.starts_with("env_builder"))
        {
            keys.push((table.clone(), key.to_owned(), index));
        }
    }
    assert_eq!(keys.len(), 1 + 4 + 7 + 2 + 3 + 5 + 10, "{keys:?}");
    for (table, key, index) in keys {
        let without: String = text
            .lines()
            .enumerate()
            .filter(|(n, _)| *n != index)
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        let line = text.lines().nth(index).expect("the line");
        let got = problems(&without);
        let want = format!("{table}.{key} is missing");
        let missing: Vec<_> = got.iter().filter(|p| p.ends_with("is missing")).collect();
        assert_eq!(missing, [&want], "{line}: {got:?}");
    }
}

/// The plan's edge case: `[replica.agent]` with no image refuses every
/// configuration an agent writes, so it is refused.
#[test]
fn agent_images_must_not_be_empty() {
    let text = format!("{LEAST}{}", agent_table());
    let start = text.find("[[replica.agent.images]]").expect("images");
    let end = text.find("[replica.agent.max_pod]").expect("max_pod");
    let empty = format!(
        "{}{}",
        text[..start].replace("egress = [", "images = []\negress = ["),
        &text[end..]
    );
    assert_eq!(
        one_problem(&empty),
        "replica.agent.images must name at least one image: with none every configuration an \
         agent writes is refused"
    );
}

/// The plan's edge case: two spellings of one pin are refused, and so is
/// the same pair twice; one repository at two digests is two pins.
#[test]
fn two_spellings_of_one_pin_are_refused() {
    let more = |image: &str, digest: &str| {
        onboarding_with(
            "[replica.agent.max_pod]",
            &format!(
                "[[replica.agent.images]]\nimage = \"{image}\"\ndigest = \"{digest}\"\n\
                 [replica.agent.max_pod]"
            ),
        )
    };
    for spelling in [
        "docker.io/library/node",
        "registry-1.docker.io/library/node",
    ] {
        assert_eq!(
            one_problem(&more(spelling, &digest('a'))),
            "replica.agent.images[2] is replica.agent.images[0] written another way: both are \
             the image store's pin of docker.io/library/node",
            "{spelling}"
        );
    }
    assert_eq!(
        one_problem(&more("library/node", &digest('a'))),
        "replica.agent.images[2] is replica.agent.images[0] again"
    );
    let config = load_text(&more("library/node", &digest('c')));
    assert_eq!(config.load_policy().images().len(), 3);
    let images = config.load_policy().images().to_vec();
    let pins = agent_pins(&config.images.policy, &images).expect("pins");
    assert_eq!(pins.len(), 3);
    assert!(pins.iter().all(|p| p.registry == "docker.io"));
    // `node` is a repository of its own (ADR-009 D9), so another pin.
    load_text(&more("node", &digest('a')));
}

/// The plan's edge case: an image the store's policy would refuse to an
/// agent (outside the Docker Official Images exemption and every
/// required rule) is refused when the policy is built, at the start; one
/// the exemption or a required rule covers is pinned.
#[test]
fn agent_image_the_policy_refuses_is_refused() {
    let with = |image: &str, signatures: &str| {
        let text = onboarding_with(
            "image = \"library/postgres\"",
            &format!("image = \"{image}\""),
        );
        format!("{text}{signatures}")
    };
    let build = |text: &str| {
        let config = load_text(text);
        let images = config.load_policy().images().to_vec();
        config.images.policy.build(None, Some(&images))
    };
    let why = build(&with("node", "")).expect_err("refused");
    assert_eq!(
        why,
        "replica.agent.images[1] (docker.io/node) is covered by no required rule of \
         images.signatures and no agent exemption, so every agent pull of it would be refused"
    );
    let built = build(&with("library/ruby", "")).expect("pinned");
    assert!(built.pinned_agent_images_only());
    let none = "[images.signatures]\ndefault = \"off\"\nagent_exemptions = []\n";
    let why = build(&with("library/ruby", none)).expect_err("no exemption");
    assert!(
        why.starts_with("replica.agent.images[0] (docker.io/library/node)"),
        "{why}"
    );
    assert!(
        why.contains("; replica.agent.images[1] (docker.io/library/ruby)"),
        "{why}"
    );
    // Without `[replica.agent]` the mode is off and nothing is pinned.
    let plain = load_text(LEAST);
    let built = plain.images.policy.build(None, None).expect("a policy");
    assert!(!built.pinned_agent_images_only());
}

/// The plan's edge case: an image of a registry the file does not list
/// is refused at load; listed, it is pinned on it.
#[test]
fn agent_image_of_an_unlisted_registry_is_refused() {
    let text = onboarding_with("image = \"library/postgres\"", "image = \"ghcr.io/o/x\"");
    assert_eq!(
        one_problem(&text),
        "replica.agent.images[1] names a registry that is not in images.registries"
    );
    let listed = format!(
        "{text}[[images.registries]]\nname = \"docker.io\"\n[[images.registries]]\n\
         name = \"ghcr.io\"\ntoken_hosts = [\"ghcr.io\"]\n"
    );
    let config = load_text(&listed);
    let images = config.load_policy().images().to_vec();
    let pins = agent_pins(&config.images.policy, &images).expect("pins");
    assert_eq!(pins[1].registry, "ghcr.io");
    assert_eq!(pins[1].repository, "o/x");
}

/// The plan's edge case: an entry is held to the rules of a
/// `[[container]]`'s `image` and `digest`, as the loader compares them.
#[test]
fn agent_image_entry_rules() {
    let a = digest('a');
    for bad in [
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha512:{}", "a".repeat(64)),
        format!("{a} "),
        a.to_uppercase(),
    ] {
        let text = onboarding_with(
            &format!("digest = \"{}\"", digest('b')),
            &format!("digest = \"{bad}\""),
        );
        assert_eq!(
            one_problem(&text),
            "replica.agent.images[1].digest must be sha256: and 64 lower-case hexadecimal digits",
            "{bad}"
        );
    }
    for bad in [
        "library/postgres:17",
        "Library/postgres",
        "library//postgres",
        "",
    ] {
        let text = onboarding_with(
            "image = \"library/postgres\"",
            &format!("image = \"{bad}\""),
        );
        assert_eq!(
            one_problem(&text),
            "replica.agent.images[1].image must be a repository name as a [[container]] writes \
             it: 1 to 255 bytes of a-z, 0-9, '.', '_', '-', '/' and a registry port, without a \
             tag",
            "{bad}"
        );
    }
}

/// The plan's edge cases: GitHub and the names beneath it, an empty
/// label, a look-alike, addresses and another port are refused, each with
/// its reason and never echoed.
#[test]
fn agent_egress_refuses_github_and_lookalikes() {
    let refused = |entry: &str| {
        let text = onboarding_with(
            "egress = [\"registry.npmjs.org:443\", ",
            &format!("egress = [\"{entry}\", \"registry.npmjs.org:443\", "),
        );
        let got = one_problem(&text);
        assert!(
            got.starts_with("replica.agent.egress[0] "),
            "{entry}: {got}"
        );
        assert!(!got.contains(entry), "{entry}: {got}");
        got
    };
    for github in [
        "github.com:443",
        "GITHUB.COM:443",
        "api.github.com:443",
        "x.githubusercontent.com:443",
        "ghcr.io:443",
    ] {
        assert!(refused(github).contains("GitHub"), "{github}");
    }
    for grammar in [
        "github.com.:443",
        "g\u{456}thub.com:443",
        "registry.npmjs.org",
    ] {
        assert!(refused(grammar).ends_with("is no host:port"), "{grammar}");
    }
    for address in ["1.2.3.4:443", "[::1]:443"] {
        assert!(
            refused(address).ends_with("is an address, not a name"),
            "{address}"
        );
    }
    assert!(refused("registry.npmjs.org:80").contains("on port 443"));
    // An empty list names no host: a configuration's prepare reaches none.
    let none = onboarding_with(
        "egress = [\"registry.npmjs.org:443\", \"registry.yarnpkg.com:443\"]",
        "egress = []",
    );
    assert!(load_text(&none).load_policy().agent_egress().is_empty());
}

/// The plan's edge case: an entry twice, also in another case, is
/// refused; the kept entries are canonical.
#[test]
fn agent_egress_duplicates_refused() {
    for second in ["registry.npmjs.org:443", "Registry.NPMJS.org:443"] {
        let text = onboarding_with(
            "\"registry.yarnpkg.com:443\"]",
            &format!("\"registry.yarnpkg.com:443\", \"{second}\"]"),
        );
        assert_eq!(
            one_problem(&text),
            "replica.agent.egress[2] is in the list twice, perhaps in another case",
            "{second}"
        );
    }
    let upper = onboarding_with(
        "\"registry.yarnpkg.com:443\"",
        "\"Registry.Yarnpkg.COM:443\"",
    );
    assert_eq!(
        load_text(&upper).load_policy().agent_egress(),
        ["registry.npmjs.org:443", "registry.yarnpkg.com:443"]
    );
}

/// The plan's edge case: each of the nine maxima at 0 is refused and at
/// 1 passes.
#[test]
fn agent_maxima_zero_refused() {
    let text = format!("{LEAST}{}", agent_table());
    let maxima: Vec<(String, String)> = text
        .lines()
        .skip_while(|l| *l != "[replica.agent.max_pod]")
        .filter(|l| !l.starts_with('['))
        .map(|l| {
            let (key, value) = l.split_once(" = ").expect("a key");
            (key.to_owned(), value.to_owned())
        })
        .collect();
    assert_eq!(maxima.len(), 9);
    for (n, (key, value)) in maxima.iter().enumerate() {
        let table = if n < 7 { "max_pod" } else { "max_command" };
        let line = format!("\n{key} = {value}\n");
        let at = |v: u32| text.replacen(&line, &format!("\n{key} = {v}\n"), 1);
        let max = if matches!(key.as_str(), "processes" | "cpu_millis") {
            "4294967295"
        } else {
            "9223372036854775807"
        };
        assert_eq!(
            one_problem(&at(0)),
            format!("replica.agent.{table}.{key} must be an integer from 1 to {max}")
        );
        load_text(&at(1));
    }
}

/// The plan's edge cases: `attempts` from 1 to 32 (ADR-072 D7), a cost
/// and a duration above 0.
#[test]
fn env_builder_budget_bounds() {
    let at = |key: &str, value: &str| {
        let from = match key {
            "attempts" => "attempts = 16",
            "cost_micro_usd" => "cost_micro_usd = 32000000",
            _ => "duration_ms = 30000000",
        };
        onboarding_with(from, &format!("{key} = {value}"))
    };
    for ok in ["1", "32"] {
        let config = load_text(&at("attempts", ok));
        let attempts = config.env_builder.expect("[env_builder]").budget.attempts;
        assert_eq!(attempts.to_string(), ok);
    }
    for bad in ["0", "33", "-1"] {
        assert_eq!(
            one_problem(&at("attempts", bad)),
            "env_builder.attempts must be an integer from 1 to 32",
            "{bad}"
        );
    }
    for key in ["cost_micro_usd", "duration_ms"] {
        let got = problems(&at(key, "0"));
        assert!(
            got.contains(&format!(
                "env_builder.{key} must be an integer from 1 to 9223372036854775807"
            )),
            "{key}: {got:?}"
        );
        assert_eq!(got.len(), 1, "{key}: {got:?}");
    }
}

/// The plan's edge cases: one job's cost and wall time fit the build's,
/// inclusive; `max_turns` and `output_bytes` above 0; the model by the
/// adapter's rule.
#[test]
fn env_builder_job_within_the_build() {
    let job = |from: &str, to: &str| onboarding_with(from, to);
    let cost = "max_job_cost_micro_usd = 2000000";
    let wall = "\nwall_ms = 1800000\n";
    load_text(&job(cost, "max_job_cost_micro_usd = 32000000"));
    assert_eq!(
        one_problem(&job(cost, "max_job_cost_micro_usd = 32000001")),
        "env_builder.job.max_job_cost_micro_usd must be at most env_builder.cost_micro_usd, or \
         one job alone could overrun the build's cost"
    );
    load_text(&job(wall, "\nwall_ms = 30000000\n"));
    assert_eq!(
        one_problem(&job(wall, "\nwall_ms = 30000001\n")),
        "env_builder.job.wall_ms must be at most env_builder.duration_ms, or one job alone could \
         overrun the build's duration"
    );
    assert_eq!(
        one_problem(&job("max_turns = 40", "max_turns = 0")),
        "env_builder.job.max_turns must be an integer from 1 to 4294967295"
    );
    assert_eq!(
        one_problem(&job("output_bytes = 16777216", "output_bytes = 0")),
        "env_builder.job.output_bytes must be an integer from 1 to 9223372036854775807"
    );
    let long = "m".repeat(MAX_MODEL_BYTES + 1);
    for model in ["-x", "", " ", "son net", long.as_str()] {
        assert_eq!(
            one_problem(&job("model = \"sonnet\"", &format!("model = \"{model}\""))),
            "env_builder.job.model must be 1 to 128 bytes of printable ASCII without space, not \
             starting with '-'",
            "{model}"
        );
    }
    load_text(&job(
        "model = \"sonnet\"",
        &format!("model = \"{}\"", &long[1..]),
    ));
}

/// The plan's edge case: the builder's pod runs an image of
/// `[replica.agent.images]`, as written; its user and limits hold for a
/// pod of one container.
#[test]
fn builder_pod_image_must_be_listed() {
    let pod_digest = format!(
        "image = \"library/node\"\ndigest = \"{}\"\nuser",
        digest('a')
    );
    let listed = "env_builder.pod.image and digest must be one of replica.agent.images, as written";
    for (image, digest) in [
        ("library/node", digest('b')),
        ("library/ruby", digest('a')),
        ("docker.io/library/node", digest('a')),
    ] {
        let text = onboarding_with(
            &pod_digest,
            &format!("image = \"{image}\"\ndigest = \"{digest}\"\nuser"),
        );
        assert_eq!(one_problem(&text), listed, "{image}@{digest}");
    }
    let postgres = onboarding_with(
        &pod_digest,
        &format!(
            "image = \"library/postgres\"\ndigest = \"{}\"\nuser",
            digest('b')
        ),
    );
    load_text(&postgres);
    assert_eq!(
        one_problem(&format!("{LEAST}{}", env_table())),
        "env_builder.pod.image and digest must be one of replica.agent.images, and the file has \
         no [replica.agent]"
    );
    // A problem in `[replica.agent]` is told once, not again here.
    let broken = onboarding_with("wall_ms = 2400000", "wall_ms = 0");
    assert_eq!(
        one_problem(&broken),
        "replica.agent.max_command.wall_ms must be an integer from 1 to 9223372036854775807"
    );
    for (user, ok) in [
        ("0", true),
        ("4294967294", true),
        ("4294967295", false),
        ("-1", false),
    ] {
        let text = onboarding_with("user = 1000", &format!("user = {user}"));
        if ok {
            assert_eq!(
                load_text(&text)
                    .env_builder
                    .expect("table")
                    .pod
                    .user
                    .to_string(),
                user
            );
        } else {
            assert_eq!(
                one_problem(&text),
                "env_builder.pod.user must be a uid from 0 to 4294967294",
                "{user}"
            );
        }
    }
    let small = onboarding_with("memory_bytes = 4294967296", "memory_bytes = 1");
    let got = one_problem(&small);
    assert!(
        got.starts_with(
            "env_builder.pod.memory_bytes and the other limits: the memory file systems"
        ),
        "{got}"
    );
    let floor = onboarding_with("processes = 256", "processes = 2");
    assert!(one_problem(&floor).contains("processes is 2, the pod needs at least 3"));
}

/// Unknown keys in both tables are named.
#[test]
fn unknown_onboarding_keys() {
    for (from, to, want) in [
        (
            "[replica.agent]\n",
            "[replica.agent]\nhosts = []\n",
            "replica.agent.hosts",
        ),
        (
            "[env_builder.job]\n",
            "[env_builder.job]\nturns = 1\n",
            "env_builder.job.turns",
        ),
        (
            "[env_builder.pod]\n",
            "[env_builder.pod]\nservices = []\n",
            "env_builder.pod.services",
        ),
        (
            "[replica.agent.max_pod]\n",
            "[replica.agent.max_pod]\ngpu = 1\n",
            "replica.agent.max_pod.gpu",
        ),
    ] {
        assert_eq!(
            one_problem(&onboarding_with(from, to)),
            format!("{want} is no key this program knows")
        );
    }
}
