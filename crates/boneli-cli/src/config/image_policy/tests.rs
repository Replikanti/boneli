//! The image policy: the keys, what each refusal names, and the policy
//! they build.

use super::*;

use std::fs;

use boneli_app::ImageOrigin;
use boneli_oci::{Decision, ExemptScope};
use boneli_sigstore::{GITHUB_ACTIONS_ISSUER, SLSA_PROVENANCE_V1_PREDICATE};

use crate::config::{Config, parse};
use crate::work::tests::Scratch;

/// The least file, with `images` (whole TOML lines) after `images.root`
/// and the trust directories in `base`.
fn file(base: Option<&Path>, images: &str) -> String {
    let trust = base.map_or(String::new(), |base| {
        format!("[trust]\nbase = \"{}\"\n", base.display())
    });
    format!(
        "work = \"/w\"\n[store]\nroot = \"/s\"\n[sandbox.linux]\nshim = \"/shim\"\n\
         [egress]\nbinary = \"/e\"\n{trust}[images]\nroot = \"/i\"\n{images}"
    )
}

fn load(images: &str) -> Config {
    load_in(Path::new("/t"), images)
}

fn load_in(base: &Path, images: &str) -> Config {
    let text = file(Some(base), images);
    parse(text.as_bytes()).unwrap_or_else(|e| panic!("{images}\n{e}"))
}

fn problems(images: &str) -> Vec<String> {
    match parse(file(Some(Path::new("/t")), images).as_bytes()) {
        Err(e) => {
            assert!(!e.problems.is_empty(), "{images}\nrefused without a reason");
            e.problems
        }
        Ok(got) => panic!("{images}\nloaded as {:?}", got.images.policy),
    }
}

/// `images` is refused for exactly one reason, which starts with `want`.
fn refused(images: &str, want: &str) {
    let got = problems(images);
    assert_eq!(got.len(), 1, "{images}\n{got:?}");
    assert!(got[0].starts_with(want), "{images}\n{got:?}\nnot {want}");
}

/// What a build of `config` is refused with.
fn unbuilt(config: &Config) -> String {
    match config.images.policy.build(config.trust.as_ref(), None) {
        Ok(policy) => panic!("built {policy:?}"),
        Err(why) => why,
    }
}

/// A file of the test data of a crate beside this one.
fn data(path: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

const SIGSTORE_ROOT: &str = "boneli-oci/tests/data/sigstore-trusted-root.json";
const GITHUB_ROOT: &str = "boneli-sigstore/tests/data/github-trusted-root.json";
const KEY: &str = "boneli-oci/tests/data/test-only-signer.pub.pem";

/// Writes `bytes` to `path`, which nobody else can write to.
fn put(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().expect("a directory");
    fs::create_dir_all(dir).expect("mkdir");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::write(path, bytes).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// A trust base with the root `name` of `from`.
fn base_with(roots: &[(&str, &str)]) -> Scratch {
    let scratch = Scratch::new();
    for (name, from) in roots {
        let path = scratch.path().join(name).join("trusted_root.json");
        put(&path, &data(from));
    }
    scratch
}

/// `[images.signatures]` with `default = "required"` under the keyless
/// trust `t` of `root`, and `more` lines in its table.
fn keyless_trust(root: &str, more: &str) -> String {
    format!(
        "[images.signatures]\ndefault = \"required\"\ndefault_trust = \"t\"\n\
         [[images.signatures.trusts]]\nname = \"t\"\nroot = \"{root}\"\n{more}\n\
         [[images.signatures.trusts.identities]]\n\
         issuer = \"{GITHUB_ACTIONS_ISSUER}\"\nuri_prefix = \"https://github.com/o/r/\"\n"
    )
}

/// A file without any of the new keys builds what the store had before
/// there were any: Docker Hub alone and no check of the operator's images.
/// The one thing beside it is the exemption of the Docker Official Images
/// for references an agent chose.
#[test]
fn absent_keys_change_nothing() {
    let config = load("");
    assert_eq!(config.images.policy, ImagePolicy::absent());
    let before = SignaturePolicy::off()
        .with_agent_exemptions(vec![AgentExemption::docker_official_images()])
        .expect("the preset");
    let built = config.images.policy.build(None, None).expect("a policy");
    assert_eq!(format!("{built:?}"), format!("{before:?}"));
    for repository in ["library/node", "me/app"] {
        let repository = Repository::parse(repository).expect("a repository");
        assert!(matches!(
            built.decide("docker.io", &repository, ImageOrigin::Operator),
            Decision::Unchecked
        ));
    }
}

/// Every key set, and each read into its own field.
#[test]
fn every_policy_key_is_read() {
    let config = load(
        r#"
default_registry = "ghcr.io"
[[images.registries]]
name = "ghcr.io"
token_hosts = ["ghcr.io"]
redirect_suffixes = [".githubusercontent.com"]
redirect_hosts = ["blobs.example.com"]
[[images.registries]]
name = "mirror.example"
api = "api.mirror.example:5000"
[images.signatures]
default = "required"
default_trust = "own-key"
agent_exemptions = []
[[images.signatures.rules]]
registry = "ghcr.io"
requirement = "off"
[[images.signatures.rules]]
registry = "ghcr.io"
repository = "o/app"
requirement = "required"
trust = "release_1"
[[images.signatures.rules]]
registry = "mirror.example"
repository_prefix = "o/"
requirement = "required"
trust = "own-key"
[[images.signatures.trusts]]
name = "own-key"
keys = ["/k/a.pem", "/k/b.pem"]
[[images.signatures.trusts]]
name = "release_1"
root = "github"
predicate_types = ["https://slsa.dev/provenance/v1"]
no_log = true
[[images.signatures.trusts.identities]]
issuer = "https://token.actions.githubusercontent.com"
uri = "https://github.com/o/r/.github/workflows/w.yml@refs/heads/main"
[[images.signatures.trusts.identities]]
issuer = "https://accounts.example"
email = "a@example.com"
[[images.signatures.trusts.identities]]
issuer = "https://token.actions.githubusercontent.com"
uri_prefix = "https://github.com/o/"
[images.signatures.trusts.claims]
builder_id = "https://b.example/1"
repository = "https://github.com/o/r"
ref_prefix = "refs/tags/"
[[images.signatures.trusts.claims.materials]]
uri = "git+https://github.com/o/r"
algorithm = "gitCommit"
digest = "0a"
[images.signatures.trusts.certificate_claims]
repository_prefix = "https://github.com/o/"
ref = "refs/heads/main"
repository_id = "12"
workflow_path = ".github/workflows/w.yml"
triggers = ["push", "schedule"]
statement_agreement = true
"#,
    );
    let ghcr = Registry::new(
        "ghcr.io",
        "ghcr.io",
        &["ghcr.io"],
        &[".githubusercontent.com"],
    )
    .and_then(|r| r.with_redirect_hosts(&["blobs.example.com"]))
    .expect("a registry");
    let mirror =
        Registry::new("mirror.example", "api.mirror.example:5000", &[], &[]).expect("a registry");
    let identity = |issuer: &str, san| Identity::new(issuer, san).expect("an identity");
    let exact = |text: &str| Some(ClaimMatch::Exact(text.to_owned()));
    let prefix = |text: &str| Some(ClaimMatch::Prefix(text.to_owned()));
    let commit = Material::new("git+https://github.com/o/r", "gitCommit", "0a").expect("material");
    let rule = |registry: &str, scope, asked| Rule {
        registry: registry.to_owned(),
        scope,
        asked,
    };
    let repository = Repository::parse("o/app").expect("a repository");
    let want = ImagePolicy {
        registries: vec![ghcr.clone(), mirror],
        default_registry: ghcr,
        default: Asked::Required(0),
        rules: vec![
            rule("ghcr.io", RepoScope::Registry, Asked::Off),
            rule("ghcr.io", RepoScope::Exact(repository), Asked::Required(1)),
            rule(
                "mirror.example",
                RepoScope::Prefix("o/".to_owned()),
                Asked::Required(0),
            ),
        ],
        trusts: vec![
            TrustKeys {
                name: "own-key".to_owned(),
                keys: vec!["/k/a.pem".into(), "/k/b.pem".into()],
                keyless: None,
                predicate_types: vec![COSIGN_SIGN_PREDICATE.to_owned()],
                claims: None,
                certificate_claims: None,
                no_log: false,
            },
            TrustKeys {
                name: "release_1".to_owned(),
                keys: Vec::new(),
                keyless: Some((
                    RootName::Github,
                    vec![
                        identity(
                            GITHUB_ACTIONS_ISSUER,
                            SanRule::Uri(
                                "https://github.com/o/r/.github/workflows/w.yml@refs/heads/main"
                                    .to_owned(),
                            ),
                        ),
                        identity(
                            "https://accounts.example",
                            SanRule::Email("a@example.com".to_owned()),
                        ),
                        identity(
                            GITHUB_ACTIONS_ISSUER,
                            SanRule::UriPrefix("https://github.com/o/".to_owned()),
                        ),
                    ],
                )),
                predicate_types: vec![SLSA_PROVENANCE_V1_PREDICATE.to_owned()],
                claims: Some(
                    Claims::new(
                        Some("https://b.example/1"),
                        exact("https://github.com/o/r"),
                        prefix("refs/tags/"),
                        vec![commit],
                    )
                    .expect("claims"),
                ),
                certificate_claims: Some(
                    CertificateClaims::new(
                        prefix("https://github.com/o/"),
                        exact("refs/heads/main"),
                        vec!["push".to_owned(), "schedule".to_owned()],
                    )
                    .and_then(|c| c.with_repository_id("12"))
                    .and_then(|c| c.with_workflow_path(".github/workflows/w.yml"))
                    .expect("certificate claims")
                    .with_statement_agreement(),
                ),
                no_log: true,
            },
        ],
        agent_exemptions: Vec::new(),
    };
    assert_eq!(config.images.policy, want);
    assert_eq!(want.counts(), (2, 1));
}

/// The policy the store gets, from the file: the rules with their trusts,
/// the default and the exemptions.
#[test]
fn files_build_the_librarys_policy() {
    let base = base_with(&[("sigstore", SIGSTORE_ROOT), ("github", GITHUB_ROOT)]);
    let key = base.path().join("k").join("key.pem");
    put(&key, &data(KEY));
    let root = |from| Arc::new(TrustedRoot::from_json(&data(from)).expect("a root"));
    let pem = || PublicKey::from_pem(&data(KEY)).expect("a key");
    let workflow = || {
        let san = SanRule::UriPrefix("https://github.com/o/r/".to_owned());
        vec![Identity::new(GITHUB_ACTIONS_ISSUER, san).expect("an identity")]
    };
    let cosign = || vec![COSIGN_SIGN_PREDICATE.to_owned()];
    let keyed = Arc::new(ImageTrust::new(vec![pem()], None, cosign()).expect("a trust"));
    let sigstore = ImageTrust::new(
        Vec::new(),
        Some((root(SIGSTORE_ROOT), workflow())),
        cosign(),
    )
    .expect("a trust");
    let claims = CertificateClaims::new(
        Some(ClaimMatch::Exact("https://github.com/o/r".to_owned())),
        None,
        vec!["push".to_owned()],
    )
    .expect("claims");
    let no_log = ImageTrust::new(Vec::new(), Some((root(GITHUB_ROOT), workflow())), cosign())
        .and_then(|t| t.with_certificate_claims(claims))
        .and_then(ImageTrust::with_no_log)
        .expect("a trust");
    let official = || vec![AgentExemption::docker_official_images()];
    let policy = |default, rules, exemptions| {
        SignaturePolicy::new(default, rules)
            .and_then(|p| p.with_agent_exemptions(exemptions))
            .expect("a policy")
    };
    let of_key = format!(
        "[[images.signatures.trusts]]\nname = \"t\"\nkeys = [\"{}\"]\n",
        key.display()
    );
    let rule = |scope: &str| {
        format!(
            "[[images.signatures.rules]]\nregistry = \"docker.io\"\n{scope}\
             requirement = \"required\"\ntrust = \"t\"\n"
        )
    };
    let hub = |scope| PolicyRule {
        registry: "docker.io".to_owned(),
        scope,
        requirement: Requirement::Required(Arc::clone(&keyed)),
    };
    let cases = [
        (
            "[images.signatures]\ndefault = \"off\"\n".to_owned(),
            policy(Requirement::Off, Vec::new(), official()),
        ),
        (
            format!(
                "[images.signatures]\ndefault = \"off\"\nagent_exemptions = []\n{}{}{of_key}",
                rule("repository = \"library/node\"\n"),
                rule("repository_prefix = \"o/\"\n"),
            ),
            policy(
                Requirement::Off,
                vec![
                    hub(RepoScope::Exact(
                        Repository::parse("library/node").expect("a repository"),
                    )),
                    hub(RepoScope::Prefix("o/".to_owned())),
                ],
                Vec::new(),
            ),
        ),
        (
            keyless_trust("sigstore", ""),
            policy(
                Requirement::Required(Arc::new(sigstore)),
                Vec::new(),
                official(),
            ),
        ),
        (
            keyless_trust("github", "no_log = true")
                + "[images.signatures.trusts.certificate_claims]\n\
                   repository = \"https://github.com/o/r\"\ntriggers = [\"push\"]\n",
            policy(
                Requirement::Required(Arc::new(no_log)),
                Vec::new(),
                official(),
            ),
        ),
    ];
    for (text, want) in cases {
        let config = load_in(base.path(), &text);
        let got = config
            .images
            .policy
            .build(config.trust.as_ref(), None)
            .unwrap_or_else(|e| panic!("{text}\n{e}"));
        assert_eq!(format!("{got:?}"), format!("{want:?}"), "{text}");
    }
}

/// Absent, the preset; an empty list, nobody; and no preset for a registry
/// that is not there.
#[test]
fn exemption_defaults() {
    let exemptions = |text: &str| load(text).images.policy.agent_exemptions;
    let preset = vec![AgentExemption {
        registry: "docker.io".to_owned(),
        scope: ExemptScope::Prefix("library/".to_owned()),
    }];
    let table = "[images.signatures]\ndefault = \"off\"\n";
    let named = "agent_exemptions = [\"docker-official-images\"]\n";
    assert_eq!(exemptions(""), preset);
    assert_eq!(exemptions(table), preset);
    assert_eq!(exemptions(&format!("{table}{named}")), preset);
    assert_eq!(exemptions(&format!("{table}agent_exemptions = []\n")), []);
    let other = "default_registry = \"r.example\"\n[[images.registries]]\nname = \"r.example\"\n";
    assert_eq!(exemptions(other), []);
    refused(
        &format!("{other}{table}{named}"),
        "images.signatures.agent_exemptions[0] is of docker.io, which images.registries does not",
    );
    for value in ["docker.io/library/", "Docker-Official-Images", "*", ""] {
        refused(
            &format!("{table}agent_exemptions = [\"{value}\"]\n"),
            "images.signatures.agent_exemptions[0] must be \"docker-official-images\"",
        );
    }
    let twice = "agent_exemptions = [\"docker-official-images\", \"docker-official-images\"]\n";
    refused(
        &format!("{table}{twice}"),
        "images.signatures.agent_exemptions is refused: invalid signature policy: ",
    );
}

/// Docker Hub's entry has the library's hosts for every key it leaves out,
/// and what it gives takes their place, an empty list included.
#[test]
fn docker_hub_entry_keeps_its_hosts() {
    let registry = |keys: &str| {
        let config = load(&format!(
            "[[images.registries]]\nname = \"docker.io\"\n{keys}"
        ));
        assert_eq!(config.images.policy.registries.len(), 1);
        config.images.policy.default_registry
    };
    assert_eq!(registry(""), Registry::docker_hub());
    let without = Registry::docker_hub()
        .with_redirect_hosts(&[])
        .expect("no hosts");
    assert_eq!(registry("redirect_hosts = []\n"), without);
    let own = Registry::new("docker.io", "hub.example", &[], &[]).expect("a registry");
    assert_eq!(
        registry(
            "api = \"hub.example\"\ntoken_hosts = []\nredirect_suffixes = []\nredirect_hosts = []\n"
        ),
        own
    );
}

#[test]
fn registry_problems() {
    let one = |keys: &str| format!("[[images.registries]]\n{keys}");
    let named = |keys: &str| one(&format!("name = \"r.example\"\n{keys}"));
    let cases = [
        (
            "registries = []\n".to_owned(),
            "images.registries must list",
        ),
        (
            "registries = \"docker.io\"\n".to_owned(),
            "images.registries must be an array of tables, it is a string",
        ),
        (
            "registries = [\"docker.io\"]\n".to_owned(),
            "images.registries[0] must be a table, it is a string",
        ),
        (
            one("api = \"r.example\"\n"),
            "images.registries[0].name is missing",
        ),
        (
            one("name = \"r.example:5000\"\n"),
            "images.registries[0].name is refused: invalid registry: ",
        ),
        (
            one("name = \"https://r.example\"\n"),
            "images.registries[0].name is refused: invalid registry: ",
        ),
        (
            named("api = \"r.example/v2\"\n"),
            "images.registries[0].api is refused: invalid registry: ",
        ),
        (
            named("api = 5\n"),
            "images.registries[0].api must be a string, it is an integer",
        ),
        (
            named("token_hosts = [\"t.example\", \"t example\"]\n"),
            "images.registries[0].token_hosts[1] is refused: invalid registry: ",
        ),
        (
            named("redirect_suffixes = [\"cdn.example\"]\n"),
            "images.registries[0].redirect_suffixes[0] is refused: invalid registry: ",
        ),
        (
            named("redirect_hosts = [\".cdn.example\"]\n"),
            "images.registries[0].redirect_hosts[0] is refused: invalid registry: ",
        ),
        (
            named("redirect_hosts = [\"CDN.example\"]\n"),
            "images.registries[0].redirect_hosts[0] is refused: invalid registry: ",
        ),
        (
            named("credentials = \"x\"\n"),
            "images.registries[0].credentials is no key this program knows",
        ),
        (
            named(""),
            "images.default_registry is missing, and images.registries has no docker.io",
        ),
        (
            "default_registry = \"ghcr.io\"\n".to_owned(),
            "images.default_registry names no registry of images.registries",
        ),
        (
            "default_registry = 1\n".to_owned(),
            "images.default_registry must be a string",
        ),
        ("registry = 1\n".to_owned(), "images.registry is no key"),
    ];
    for (text, want) in cases {
        let got = problems(&text);
        assert!(got.iter().any(|p| p.starts_with(want)), "{text}\n{got:?}");
    }
}

/// Two entries an image name could mean either of are refused: the store
/// takes the first, and a rule on the second one's name would never hold.
#[test]
fn registries_share_no_host() {
    let hub = "[[images.registries]]\nname = \"docker.io\"\n";
    for second in [
        "name = \"docker.io\"\n",
        "name = \"registry-1.docker.io\"\n",
        "name = \"m.example\"\napi = \"docker.io\"\n",
        "name = \"m.example\"\napi = \"registry-1.docker.io:5000\"\n",
        "name = \"DOCKER.io\"\n",
    ] {
        refused(
            &format!("{hub}[[images.registries]]\n{second}"),
            "images.registries[1] has the name or the API host of registries[0]",
        );
    }
    let two = format!("{hub}[[images.registries]]\nname = \"m.example\"\n");
    assert_eq!(load(&two).images.policy.registries.len(), 2);
}

/// A trust for rules to name.
const TRUST: &str = "[[images.signatures.trusts]]\nname = \"t\"\nkeys = [\"/k\"]\n";

/// `[images.signatures]` with the trust `t`, used by the default, and
/// `rules`.
fn with_rules(rules: &str) -> String {
    format!("[images.signatures]\ndefault = \"required\"\ndefault_trust = \"t\"\n{rules}{TRUST}")
}

fn rule_of(keys: &str) -> String {
    format!("[[images.signatures.rules]]\n{keys}")
}

#[test]
fn rule_registry_must_be_listed() {
    for registry in ["ghcr.io", "registry-1.docker.io", "Docker.io", ""] {
        refused(
            &with_rules(&rule_of(&format!(
                "registry = \"{registry}\"\nrequirement = \"off\"\n"
            ))),
            "images.signatures.rules[0].registry names no registry of images.registries",
        );
    }
}

/// Two rules of one scope; the same repository as a prefix or of another
/// registry is another scope.
#[test]
fn duplicate_scope_is_refused() {
    let rule = |scope: &str| {
        rule_of(&format!(
            "registry = \"docker.io\"\n{scope}requirement = \"off\"\n"
        ))
    };
    let scopes = [
        "",
        "repository = \"o/a\"\n",
        "repository_prefix = \"o/a/\"\n",
    ];
    for scope in scopes {
        refused(
            &with_rules(&format!("{}{}{}", rule(""), rule(scope), rule(scope))),
            "images.signatures.rules is refused: invalid signature policy: rule ",
        );
    }
    let all: String = scopes.iter().map(|s| rule(s)).collect();
    assert_eq!(load(&with_rules(&all)).images.policy.rules.len(), 3);
}

/// Everything that would leave an image unchecked without saying so.
#[test]
fn nothing_falls_back_to_off() {
    let hub = "registry = \"docker.io\"\n";
    let rule = |keys: &str| with_rules(&rule_of(&format!("{hub}{keys}")));
    let table = |keys: &str| format!("[images.signatures]\n{keys}");
    let cases = [
        (table(""), "images.signatures.default is missing"),
        (
            table("default = \"optional\"\n"),
            "images.signatures.default must be \"off\" or \"required\"",
        ),
        (
            table("default = \"Required\"\n"),
            "images.signatures.default must be \"off\" or \"required\"",
        ),
        (
            table("default = true\n"),
            "images.signatures.default must be a string",
        ),
        (
            table("default = \"required\"\n"),
            "images.signatures.default_trust is missing: default is \"required\"",
        ),
        (
            table("default = \"required\"\ndefault_trust = \"t\"\n"),
            "images.signatures.default_trust names no trust",
        ),
        (
            table(&format!(
                "default = \"off\"\ndefault_trust = \"t\"\n{TRUST}"
            )),
            "images.signatures.default_trust has no use where default is \"off\"",
        ),
        (
            table(&format!("default = \"off\"\n{TRUST}")),
            "images.signatures.trusts[0] is named \"t\" by no rule",
        ),
        (
            rule("requirement = \"required\"\n"),
            "images.signatures.rules[0].trust is missing",
        ),
        (
            rule("trust = \"t\"\n"),
            "images.signatures.rules[0].requirement is missing",
        ),
        (
            rule("requirement = \"off\"\ntrust = \"t\"\n"),
            "images.signatures.rules[0].trust has no use",
        ),
        (
            rule("requirement = \"required\"\ntrust = \"T\"\n"),
            "images.signatures.rules[0].trust names no trust",
        ),
        (
            rule("requirement = \"required\"\ntrust = \"t\"\nrepo = \"x\"\n"),
            "images.signatures.rules[0].repo is no key this program knows",
        ),
        (
            rule("requirement = \"off\"\nrepository = \"a\"\nrepository_prefix = \"a/\"\n"),
            "images.signatures.rules[0].repository_prefix must not stand beside repository",
        ),
        (
            rule("requirement = \"off\"\nrepository = [\"a\"]\n"),
            "images.signatures.rules[0].repository must be a string",
        ),
        (
            "signatures = \"required\"\n".to_owned(),
            "images.signatures must be a table, it is a string",
        ),
        (
            format!("{}[images.signature]\n", with_rules("")),
            "images.signature is no key this program knows",
        ),
        (
            with_rules("") + "[images.signatures.rule]\n",
            "images.signatures.rule is no key this program knows",
        ),
    ];
    for (text, want) in cases {
        let got = problems(&text);
        assert!(got.iter().any(|p| p.starts_with(want)), "{text}\n{got:?}");
    }
}

/// `keys` (and tables) of the trust `t`, which the default names.
fn trust_of(keys: &str) -> String {
    format!(
        "[images.signatures]\ndefault = \"required\"\ndefault_trust = \"t\"\n\
         [[images.signatures.trusts]]\nname = \"t\"\n{keys}"
    )
}

#[test]
fn trust_key_rules() {
    let identity = "[[images.signatures.trusts.identities]]\n";
    let rooted = |keys: &str| trust_of(&format!("root = \"sigstore\"\n{identity}{keys}"));
    let cases = [
        (trust_of(""), "keys is missing, and so is root"),
        (trust_of("keys = []\n"), "keys must name a file"),
        (
            trust_of("keys = [\"k.pem\"]\n"),
            "keys[0] must be an absolute",
        ),
        (
            trust_of("keys = [\"/k\", \"/k\"]\n"),
            "keys[1] is in the list twice",
        ),
        (trust_of("root = \"sigstore\"\n"), "identities is missing"),
        (
            trust_of(&format!(
                "keys = [\"/k\"]\n{identity}issuer = \"i\"\nuri = \"u\"\n"
            )),
            "root is missing: identities",
        ),
        (
            trust_of(&format!(
                "root = \"Sigstore\"\n{identity}issuer = \"i\"\nuri = \"u\"\n"
            )),
            "root must be \"sigstore\" or \"github\"",
        ),
        (
            trust_of("keys = [\"/k\"]\nno_log = \"yes\"\n"),
            "no_log must be a boolean",
        ),
        (
            trust_of("keys = [\"/k\"]\npredicate_type = \"x\"\n"),
            "predicate_type is no key",
        ),
        (rooted("uri = \"u\"\n"), "identities[0].issuer is missing"),
        (
            rooted("issuer = \"i\"\n"),
            "identities[0].uri must be given, or",
        ),
        (
            rooted("issuer = \"i\"\nuri = \"u\"\nemail = \"e\"\n"),
            "identities[0].uri must be given, or",
        ),
        (
            rooted("issuer = \"i\"\nsubject = \"u\"\nuri = \"u\"\n"),
            "identities[0].subject is no key",
        ),
    ];
    for (text, want) in cases {
        refused(&text, &format!("images.signatures.trusts[0].{want}"));
    }
    for name in ["", "a b", "a.b", "\u{e9}"] {
        let text = with_rules("").replace("name = \"t\"", &format!("name = \"{name}\""));
        refused(
            &text,
            "images.signatures.trusts[0].name must be letters, digits, '-' and '_'",
        );
    }
    refused(
        &format!("{}{TRUST}", with_rules("")),
        "images.signatures.trusts[1].name is the name of an earlier trust",
    );
}

/// What the libraries refuse is refused as they say it, under the key.
#[test]
fn library_refusals_name_the_key() {
    let at = "images.signatures.trusts[0].";
    let identity = |keys: &str| {
        trust_of(&format!(
            "root = \"sigstore\"\n[[images.signatures.trusts.identities]]\n{keys}"
        ))
    };
    let keyed = |table: &str| trust_of(&format!("keys = [\"/k\"]\n{table}"));
    let claims = |keys: &str| keyed(&format!("[images.signatures.trusts.claims]\n{keys}"));
    let certificate = |keys: &str| {
        keyed(&format!(
            "[images.signatures.trusts.certificate_claims]\n{keys}"
        ))
    };
    let material = |keys: &str| {
        claims(&format!(
            "[[images.signatures.trusts.claims.materials]]\n{keys}"
        ))
    };
    let no_boundary = "a claim prefix does not end in /";
    let not_ascii = "a claim's text is empty or not printable ASCII";
    let cases = [
        (
            identity("issuer = \"i\"\nuri_prefix = \"https://github.com/o\"\n"),
            "identities[0].uri_prefix",
            "a SAN prefix does not end in /",
        ),
        (
            identity("issuer = \"\"\nuri = \"u\"\n"),
            "identities[0].issuer",
            "an identity's issuer or SAN is empty",
        ),
        (
            identity("issuer = \"i\"\nemail = \"a b\"\n"),
            "identities[0].email",
            "an identity's issuer or SAN is empty",
        ),
        (claims(""), "claims", "a claim list names no claim"),
        (
            claims("builder_id = \"\"\n"),
            "claims.builder_id",
            not_ascii,
        ),
        (
            claims("repository_prefix = \"https://github.com/o\"\n"),
            "claims.repository_prefix",
            no_boundary,
        ),
        (
            claims("ref_prefix = \"r\"\n"),
            "claims.ref_prefix",
            no_boundary,
        ),
        (claims("ref = \"\"\n"), "claims.ref", not_ascii),
        (
            material("uri = \"\"\nalgorithm = \"a\"\ndigest = \"0\"\n"),
            "claims.materials[0].uri",
            not_ascii,
        ),
        (
            material("uri = \"u\"\nalgorithm = \"\"\ndigest = \"0\"\n"),
            "claims.materials[0].algorithm",
            not_ascii,
        ),
        (
            material("uri = \"u\"\nalgorithm = \"a\"\ndigest = \"AB\"\n"),
            "claims.materials[0].digest",
            "a material digest is not lower-case hex",
        ),
        (
            certificate("repository = \"r\"\n"),
            "certificate_claims.triggers",
            "certificate claims list no trigger",
        ),
        (
            certificate("repository_prefix = \"r\"\ntriggers = [\"push\"]\n"),
            "certificate_claims.repository_prefix",
            no_boundary,
        ),
        (
            certificate("repository_id = \"012\"\ntriggers = [\"push\"]\n"),
            "certificate_claims.repository_id",
            "a repository ID is not a decimal number",
        ),
        (
            certificate("workflow_path = \"/w\"\ntriggers = [\"push\"]\n"),
            "certificate_claims.workflow_path",
            "a workflow path is not a plain relative path",
        ),
    ];
    for (text, key, why) in cases {
        refused(&text, &format!("{at}{key} is refused: {why}"));
    }
    let rule = |keys: &str| {
        with_rules(&rule_of(&format!(
            "registry = \"docker.io\"\nrequirement = \"off\"\n{keys}"
        )))
    };
    // Without its `/` a prefix would be the name of one repository, and
    // everything the rule is for would fall to the default.
    let got = problems(&rule("repository_prefix = \"library\"\n"));
    assert_eq!(
        got,
        [
            "images.signatures.rules is refused: invalid signature policy: the prefix of rule 0 for \
          docker.io does not end in /"
        ]
    );
    for repository in ["Library/node", "library/", "a//b", ""] {
        refused(
            &rule(&format!("repository = \"{repository}\"\n")),
            "images.signatures.rules[0].repository is refused: ",
        );
    }
    for (both, first) in [("repository", "claims"), ("ref", "claims")] {
        refused(
            &claims(&format!("{both} = \"a\"\n{both}_prefix = \"a/\"\n")),
            &format!("{at}{first}.{both}_prefix must not stand beside {both}"),
        );
    }
}

/// What the libraries refuse only once the root and the keys are there:
/// the build fails, names the trust's key and builds no weaker trust.
#[test]
fn build_refusals_name_the_key() {
    let base = base_with(&[("sigstore", SIGSTORE_ROOT), ("github", GITHUB_ROOT)]);
    let key = base.path().join("k").join("key.pem");
    put(&key, &data(KEY));
    let keyed = |more: &str| trust_of(&format!("keys = [\"{}\"]\n{more}", key.display()));
    let certificate = "[images.signatures.trusts.certificate_claims]\ntriggers = [\"push\"]\n";
    let cases = [
        (
            keyless_trust("github", "no_log = true"),
            ".no_log: a trust without a transparency log needs certificate claims",
        ),
        (
            keyless_trust("sigstore", "no_log = true"),
            ".no_log: a trust without a transparency log needs a trusted root that lists no",
        ),
        (
            keyed("no_log = true\n"),
            ".no_log: a trust without a transparency log needs a keyless part",
        ),
        (
            keyed(certificate),
            ".certificate_claims: a trust with keys cannot have certificate claims",
        ),
        (
            format!(
                "{}{certificate}statement_agreement = true\n",
                keyless_trust("sigstore", "")
            ),
            ".certificate_claims: the statement agreement needs provenance claims",
        ),
        (
            keyed("[images.signatures.trusts.claims]\nbuilder_id = \"b\"\n"),
            ".claims: a trust with claims must list SLSA provenance",
        ),
        (
            keyed("predicate_types = [\"\"]\n"),
            ": a predicate type is empty or not printable ASCII",
        ),
    ];
    for (text, want) in cases {
        let why = unbuilt(&load_in(base.path(), &text));
        let want = format!("images.signatures.trusts[0]{want}");
        assert!(why.starts_with(&want), "{text}\n{why}");
    }
}

/// `root` names the directory below `trust.base`, and only that one is
/// read: with the other's root there, a missing one fails and names the
/// path. Each is told apart by what only it allows.
#[test]
fn trusted_root_follows_the_root_name() {
    for (name, other, from) in [
        ("sigstore", "github", SIGSTORE_ROOT),
        ("github", "sigstore", GITHUB_ROOT),
    ] {
        let base = base_with(&[(name, from)]);
        let config = load_in(base.path(), &keyless_trust(name, ""));
        config
            .images
            .policy
            .build(config.trust.as_ref(), None)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let why = unbuilt(&load_in(base.path(), &keyless_trust(other, "")));
        let path = base.path().join(other).join("trusted_root.json");
        for want in [
            format!("images.signatures.trusts root = \"{other}\": "),
            path.display().to_string(),
            String::from("No such file"),
            String::from("boneli trust refresh"),
        ] {
            assert!(why.contains(&want), "{why}\nwithout {want}");
        }
    }
    // Under `no_log` only GitHub's root passes, so a swap would show.
    let base = base_with(&[("sigstore", GITHUB_ROOT), ("github", SIGSTORE_ROOT)]);
    let no_log = keyless_trust("github", "no_log = true")
        + "[images.signatures.trusts.certificate_claims]\n\
           repository = \"https://github.com/o/r\"\ntriggers = [\"push\"]\n";
    let why = unbuilt(&load_in(base.path(), &no_log));
    assert!(why.contains("lists no Rekor or CT log"), "{why}");
}

/// The trusted roots and the key files are held to the configuration
/// file's own rules, and a broken one fails.
#[test]
fn trusted_files_are_checked() {
    use std::os::unix::fs::PermissionsExt;
    let base = base_with(&[("sigstore", SIGSTORE_ROOT)]);
    let root = base.path().join("sigstore").join("trusted_root.json");
    let key = base.path().join("k").join("key.pem");
    put(&key, &data(KEY));
    let of_root = load_in(base.path(), &keyless_trust("sigstore", ""));
    let of_key = load_in(
        base.path(),
        &trust_of(&format!("keys = [\"{}\"]\n", key.display())),
    );
    for (path, config, cap, at) in [
        (
            &root,
            &of_root,
            MAX_TRUSTED_ROOT_BYTES,
            "images.signatures.trusts root = \"sigstore\": ",
        ),
        (
            &key,
            &of_key,
            MAX_PUBLIC_KEY_PEM_LEN,
            "images.signatures.trusts[0].keys[0] ",
        ),
    ] {
        let good = fs::read(path).expect("read");
        let check = |want: &str| {
            let why = unbuilt(config);
            assert!(why.starts_with(at) && why.contains(want), "{why}");
        };
        config
            .images
            .policy
            .build(config.trust.as_ref(), None)
            .expect("a policy");
        fs::set_permissions(path, fs::Permissions::from_mode(0o620)).expect("chmod");
        check("writable by group or others");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::write(path, vec![b' '; cap + 1]).expect("write");
        check(&format!("larger than {cap} bytes"));
        fs::write(path, b"").expect("write");
        check("");
        let aside = path.with_extension("aside");
        fs::write(&aside, &good).expect("write");
        fs::remove_file(path).expect("rm");
        std::os::unix::fs::symlink(&aside, path).expect("ln");
        check("it is a symlink");
        fs::remove_file(path).expect("rm");
        check("No such file");
    }
}

/// Two trust directories that are one would give one root the other's
/// signers (ADR-095, D3).
#[test]
fn aliased_trust_directories_are_refused() {
    let base = base_with(&[("sigstore", SIGSTORE_ROOT)]);
    std::os::unix::fs::symlink("sigstore", base.path().join("github")).expect("ln");
    for root in ["sigstore", "github"] {
        let why = unbuilt(&load_in(base.path(), &keyless_trust(root, "")));
        assert_eq!(
            why,
            "trust.base: the trust directories of sigstore and github are one directory"
        );
    }
    // A policy that reads no root does not look at them.
    let config = load_in(base.path(), "");
    config
        .images
        .policy
        .build(config.trust.as_ref(), None)
        .expect("a policy");
}

/// A keyless trust without `trust.base` is refused while the file loads,
/// and by the build too.
#[test]
fn keyless_trust_needs_trust_base() {
    let text = file(None, &keyless_trust("sigstore", ""));
    let got = parse(text.as_bytes()).expect_err("refused").problems;
    assert_eq!(
        got,
        ["trust.base is missing: images.signatures.trusts[0].root is read below it"]
    );
    let config = load(&keyless_trust("sigstore", ""));
    let why = config.images.policy.build(None, None).expect_err("refused");
    assert!(why.starts_with("trust.base is missing"), "{why}");
}

/// The file loads before its trusted root is there: `boneli trust refresh`
/// loads the same file, and it is what makes one.
#[test]
fn the_file_loads_before_its_root_exists() {
    let base = Scratch::new();
    let config = load_in(base.path(), &keyless_trust("sigstore", ""));
    assert!(unbuilt(&config).contains("No such file"));
}

/// The example of `docs/cli.md` loads and builds, under the two roots a
/// refresh puts in the trust directories.
#[test]
fn documented_policy_builds() {
    let docs = crate::config::tests::docs();
    let section = docs
        .split("\n## The image policy\n")
        .nth(1)
        .expect("the section");
    let example = section
        .split("```toml\n")
        .nth(1)
        .and_then(|t| t.split("```").next())
        .expect("an example");
    let base = base_with(&[("sigstore", SIGSTORE_ROOT), ("github", GITHUB_ROOT)]);
    let text = file(Some(base.path()), "").replace("[images]\nroot = \"/i\"\n", example);
    let config = parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let policy = &config.images.policy;
    let built = policy.build(config.trust.as_ref(), None).expect("a policy");
    let decide = |registry: &str, repository: &str| {
        let repository = Repository::parse(repository).expect("a repository");
        matches!(
            built.decide(registry, &repository, ImageOrigin::Operator),
            Decision::Required(_)
        )
    };
    assert!(!decide("docker.io", "library/node"));
    assert!(decide("docker.io", "librarian/node"));
    assert!(decide("ghcr.io", "acme/app"));
    assert!(decide("ghcr.io", "acme/internal/app"));
    // The example's provenance-only trust is one: plain cosign signatures
    // count under `acme-release` and not under `acme-internal`.
    let claims = |repository: &str| {
        let repository = Repository::parse(repository).expect("a repository");
        match built.decide("ghcr.io", &repository, ImageOrigin::Operator) {
            Decision::Required(trust) => trust.claims().is_some(),
            _ => panic!("required"),
        }
    };
    assert!(!claims("acme/app"));
    assert!(claims("acme/internal/app"));
    assert_eq!(policy.counts(), (1, 1));
}
