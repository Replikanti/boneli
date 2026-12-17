//! The keys and the file rules.

use super::*;

use std::os::unix::fs::{PermissionsExt, symlink};

use crate::work::tests::Scratch;

/// The least a file holds.
const LEAST: &str = "\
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
        let want = format!("{want}, also with symlinks resolved");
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
        let want = format!("{want}, also with symlinks resolved");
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
        "sandbox.adapter",
        "sandbox.linux.shim",
        "sandbox.linux.layer_disk_budget",
        "sandbox.linux.total_layer_disk_budget",
        "tls.classical_hosts",
        "tls.proxy",
        "egress.binary",
        "egress.nat64_prefixes",
    ] {
        assert!(docs.contains(&format!("| `{key}` |")), "{key}");
    }
    for (key, _) in override_keys(&mut HostOverrides::default()) {
        let row = format!("| `sandbox.linux.overrides.{key}` |");
        assert!(docs.contains(&row), "{key}");
    }
}

fn docs() -> String {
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
    load_text(example);
}
