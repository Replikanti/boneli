//! The image policy of `[images]` (ADR-110): the registries an image may
//! come from, and which images must carry a signature of whom.
//!
//! It is read in two steps. [`read`] takes the keys while the file loads
//! and puts every value that needs nothing but the file through the
//! constructors of `boneli-oci` and `boneli-sigstore`, so the rules are the
//! libraries' own and their refusals name the key. [`ImagePolicy::build`]
//! reads the public keys and trusted roots the trusts name and is part of
//! every start, before anything is made; it is not part of the load,
//! because `boneli trust refresh` loads the same file and is what puts a
//! trusted root there in the first place (ADR-110, D2).
//!
//! Nothing here falls back to "off": a rule that cannot be built, a trust
//! nobody uses and a key nobody reads each refuse the whole file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use boneli_app::{CatalogueImage, ImageOrigin};
use boneli_https::{MAX_PUBLIC_KEY_PEM_LEN, PublicKey};
use boneli_oci::{
    AgentExemption, Decision, PolicyRule, Registry, RepoScope, Repository, Requirement,
    SignaturePolicy,
};
use boneli_sigstore::{
    COSIGN_SIGN_PREDICATE, CertificateClaims, ClaimMatch, Claims, ConfigError as TrustError,
    Identity, MAX_TRUSTED_ROOT_BYTES, Material, SanRule, Trust as ImageTrust, TrustedRoot,
};

use super::{Keys, Trust, agent_pins, read_operator_file};
use crate::trust::{ROOTS, RootName, check_apart};

/// Docker Hub's name in an image reference.
const DOCKER_HUB: &str = "docker.io";
/// What [`Registry::docker_hub`] is made of, for a `docker.io` entry that
/// replaces only some of it; a test holds the two together.
const DOCKER_HUB_API: &str = "registry-1.docker.io";
const DOCKER_HUB_TOKENS: &[&str] = &["auth.docker.io"];
const DOCKER_HUB_SUFFIXES: &[&str] = &[".docker.com"];
const DOCKER_HUB_REDIRECTS: &[&str] = &["docker-images-prod.s3.dualstack.us-east-1.amazonaws.com"];

/// The one preset of `agent_exemptions` (ADR-032, S4).
const DOCKER_OFFICIAL_IMAGES: &str = "docker-official-images";

/// What `[images]` says of where images come from and who signs them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImagePolicy {
    /// `registries`: every registry an image may come from.
    pub registries: Vec<Registry>,
    /// `default_registry`: the one of an image name without a host; it is
    /// in `registries`.
    pub default_registry: Registry,
    /// `signatures.default`: of an image no rule covers.
    pub default: Asked,
    /// `signatures.rules`.
    pub rules: Vec<Rule>,
    /// `signatures.trusts`.
    pub trusts: Vec<TrustKeys>,
    /// `signatures.agent_exemptions`.
    pub agent_exemptions: Vec<AgentExemption>,
}

/// What is asked of an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// No signature.
    Off,
    /// A signature under the trust at this index of
    /// [`ImagePolicy::trusts`].
    Required(usize),
}

/// One rule of `[[images.signatures.rules]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// `registry`: the name of one of [`ImagePolicy::registries`].
    pub registry: String,
    /// `repository`, `repository_prefix`, or neither: the whole registry.
    pub scope: RepoScope,
    /// `requirement` and `trust`.
    pub asked: Asked,
}

/// One trust of `[[images.signatures.trusts]]`, its files unread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustKeys {
    /// `name`, by which a rule names it.
    pub name: String,
    /// `keys`: files of one PEM public key each.
    pub keys: Vec<PathBuf>,
    /// `root` and `identities`.
    pub keyless: Option<(RootName, Vec<Identity>)>,
    /// `predicate_types`.
    pub predicate_types: Vec<String>,
    /// `claims`: of SLSA provenance (ADR-031, ADR-036).
    pub claims: Option<Claims>,
    /// `certificate_claims`: of the Fulcio leaf (ADR-034).
    pub certificate_claims: Option<CertificateClaims>,
    /// `no_log` (ADR-040).
    pub no_log: bool,
}

impl ImagePolicy {
    /// The policy of a file without any of its keys: Docker Hub alone and
    /// no signature asked of anyone.
    #[cfg(test)]
    pub(crate) fn absent() -> ImagePolicy {
        ImagePolicy {
            registries: vec![Registry::docker_hub()],
            default_registry: Registry::docker_hub(),
            default: Asked::Off,
            rules: Vec::new(),
            trusts: Vec::new(),
            agent_exemptions: vec![AgentExemption::docker_official_images()],
        }
    }

    /// The image store's policy: reads each trust's public keys and, from
    /// `<trust.base>/<root>/trusted_root.json`, its trusted root, and
    /// builds it through the libraries. Every problem is told, each with
    /// its key; a file that is missing is one.
    ///
    /// With `agent`, the images of `[replica.agent]`, the policy pins each
    /// one ([`agent_pins`]) and pulls only pinned agent images (ADR-112,
    /// D3). An image the policy would refuse to an agent all the same (no
    /// `Required` rule and no agent exemption covers it) is a problem
    /// here, at the start, and not at the first pull of every build that
    /// names it.
    pub fn build(
        &self,
        trust: Option<&Trust>,
        agent: Option<&[CatalogueImage]>,
    ) -> Result<SignaturePolicy, String> {
        let mut problems = Vec::new();
        let roots = self.trusted_roots(trust, &mut problems);
        let trusts: Vec<Option<Arc<ImageTrust>>> = self
            .trusts
            .iter()
            .enumerate()
            .map(|(n, keys)| {
                keys.build(&format!("{TRUSTS}[{n}]"), &roots, &mut problems)
                    .map(Arc::new)
            })
            .collect();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        let requirement = |asked: Asked| match asked {
            Asked::Off => Ok(Requirement::Off),
            // Never `Off` in its place: a trust that is not there is an error.
            Asked::Required(at) => trusts
                .get(at)
                .and_then(Option::as_ref)
                .map(|trust| Requirement::Required(Arc::clone(trust)))
                .ok_or_else(|| format!("{TRUSTS}[{at}] is not there")),
        };
        let rules = self
            .rules
            .iter()
            .map(|rule| {
                Ok(PolicyRule {
                    registry: rule.registry.clone(),
                    scope: rule.scope.clone(),
                    requirement: requirement(rule.asked)?,
                })
            })
            .collect::<Result<_, String>>()?;
        let policy = SignaturePolicy::new(requirement(self.default)?, rules)
            .and_then(|policy| policy.with_agent_exemptions(self.agent_exemptions.clone()))
            .map_err(|e| format!("images.signatures: {e}"))?;
        let Some(images) = agent else {
            return Ok(policy);
        };
        let pins = agent_pins(self, images).map_err(|problems| problems.join("; "))?;
        let refused: Vec<String> = pins
            .iter()
            .enumerate()
            .filter(|(_, pin)| {
                Repository::parse(&pin.repository).is_ok_and(|repository| {
                    matches!(
                        policy.decide(&pin.registry, &repository, ImageOrigin::Agent),
                        Decision::Refused
                    )
                })
            })
            .map(|(n, pin)| {
                format!(
                    "replica.agent.images[{n}] ({}/{}) is covered by no required rule of \
                     images.signatures and no agent exemption, so every agent pull of it would \
                     be refused",
                    pin.registry, pin.repository
                )
            })
            .collect();
        if !refused.is_empty() {
            return Err(refused.join("; "));
        }
        policy
            .with_agent_pins(pins)
            .map(SignaturePolicy::with_pinned_agent_images_only)
            .map_err(|e| format!("replica.agent.images: {e}"))
    }

    /// The image store's pins of `images` (`[replica.agent]`), as the
    /// `images.policy` log line names them: `registry/repository@digest`.
    pub fn agent_pin_names(&self, images: &[CatalogueImage]) -> Vec<String> {
        agent_pins(self, images)
            .unwrap_or_default()
            .into_iter()
            .map(|p| format!("{}/{}@{}", p.registry, p.repository, p.digest))
            .collect()
    }

    /// Each trusted root a trust names, read once. Before the first is
    /// read, the trust directories are told apart as a refresh tells them
    /// (ADR-095, D3): with two that are one directory, a `root = "github"`
    /// would read Sigstore's.
    fn trusted_roots(
        &self,
        trust: Option<&Trust>,
        problems: &mut Vec<String>,
    ) -> BTreeMap<RootName, Arc<TrustedRoot>> {
        let mut roots = BTreeMap::new();
        let named: Vec<RootName> = ROOTS
            .into_iter()
            .filter(|root| self.trusts.iter().any(|t| t.root() == Some(*root)))
            .collect();
        if named.is_empty() {
            return roots;
        }
        let Some(trust) = trust else {
            problems.push(format!("trust.base is missing: {TRUSTS} names a root"));
            return roots;
        };
        let dirs: Vec<_> = ROOTS.into_iter().map(|r| (r, trust.dir(r))).collect();
        if let Err(why) = check_apart(&dirs) {
            problems.push(format!("trust.base: {why}"));
            return roots;
        }
        for root in named {
            let path = trust.dir(root).join("trusted_root.json");
            let read = read_operator_file(&path, MAX_TRUSTED_ROOT_BYTES).and_then(|bytes| {
                TrustedRoot::from_json(&bytes).map_err(|e: TrustError| e.to_string())
            });
            match read {
                Ok(read) => {
                    roots.insert(root, Arc::new(read));
                }
                Err(why) => problems.push(format!(
                    "{TRUSTS} root = \"{}\": {}: {why}; `boneli trust refresh` puts it there",
                    root.name(),
                    path.display()
                )),
            }
        }
        roots
    }

    /// How many rules ask for a signature, and how many lift it.
    pub fn counts(&self) -> (usize, usize) {
        let off = self.rules.iter().filter(|r| r.asked == Asked::Off).count();
        (self.rules.len() - off, off)
    }
}

impl TrustKeys {
    fn root(&self) -> Option<RootName> {
        self.keyless.as_ref().map(|(root, _)| *root)
    }

    /// The library's trust, or a problem under `at`, the trust's place in
    /// the file. A root that could not be read has its own problem.
    fn build(
        &self,
        at: &str,
        roots: &BTreeMap<RootName, Arc<TrustedRoot>>,
        problems: &mut Vec<String>,
    ) -> Option<ImageTrust> {
        let mut keys = Vec::with_capacity(self.keys.len());
        for (n, path) in self.keys.iter().enumerate() {
            match public_key(path) {
                Ok(key) => keys.push(key),
                Err(why) => problems.push(format!("{at}.keys[{n}] {}: {why}", path.display())),
            }
        }
        let keyless = match &self.keyless {
            None => None,
            Some((root, identities)) => Some((Arc::clone(roots.get(root)?), identities.clone())),
        };
        if keys.len() != self.keys.len() {
            return None;
        }
        // The order the library asks for: the certificate claims' statement
        // agreement needs the provenance claims, the opt-in needs both.
        let built = ImageTrust::new(keys, keyless, self.predicate_types.clone())
            .map_err(|e| ("", e))
            .and_then(|trust| match &self.claims {
                None => Ok(trust),
                Some(claims) => trust
                    .with_claims(claims.clone())
                    .map_err(|e| (".claims", e)),
            })
            .and_then(|trust| match &self.certificate_claims {
                None => Ok(trust),
                Some(claims) => trust
                    .with_certificate_claims(claims.clone())
                    .map_err(|e| (".certificate_claims", e)),
            })
            .and_then(|trust| {
                if self.no_log {
                    trust.with_no_log().map_err(|e| (".no_log", e))
                } else {
                    Ok(trust)
                }
            });
        match built {
            Ok(trust) => Some(trust),
            Err((key, e)) => {
                problems.push(format!("{at}{key}: {e}"));
                None
            }
        }
    }
}

/// The key in the PEM file at `path`, under the rules of the
/// configuration file itself: who can replace it decides who signs.
fn public_key(path: &Path) -> Result<PublicKey, String> {
    let pem = read_operator_file(path, MAX_PUBLIC_KEY_PEM_LEN)?;
    PublicKey::from_pem(&pem).map_err(|e| e.to_string())
}

/// Where the trusts are, for a problem found after the load.
const TRUSTS: &str = "images.signatures.trusts";

/// Reads `registries`, `default_registry` and `signatures` of `[images]`.
/// `None` only with a problem.
pub(super) fn read(images: &mut Keys<'_>) -> Option<ImagePolicy> {
    let registries = registries(images);
    let default_registry = default_registry(images, registries.as_deref());
    let signatures = signatures(images, registries.as_deref());
    let (default, rules, trusts, agent_exemptions) = signatures?;
    Some(ImagePolicy {
        registries: registries?,
        default_registry: default_registry?,
        default,
        rules,
        trusts,
        agent_exemptions,
    })
}

/// `registries`: Docker Hub when absent, and otherwise exactly what is
/// listed.
fn registries(images: &mut Keys<'_>) -> Option<Vec<Registry>> {
    if !images.has("registries") {
        images.tables("registries");
        return Some(vec![Registry::docker_hub()]);
    }
    let entries = images.tables("registries")?;
    if entries.is_empty() {
        images.problem("registries", "must list a registry, or be left out");
        return None;
    }
    let mut good = true;
    let mut found: Vec<Registry> = Vec::with_capacity(entries.len());
    for (n, mut keys) in entries.into_iter().enumerate() {
        let read = registry(&mut keys);
        keys.done();
        let Some(read) = read else {
            good = false;
            continue;
        };
        if let Some(other) = found.iter().position(|r| r.shares_a_host(&read)) {
            // The store takes the first entry that serves a host, so a
            // rule on the second one's name would never be asked.
            images.problem(
                &format!("registries[{n}]"),
                &format!("has the name or the API host of registries[{other}]"),
            );
            good = false;
        }
        found.push(read);
    }
    good.then_some(found)
}

/// One entry. Each value goes through the library alone first, so its
/// refusal names the key it is of.
fn registry(keys: &mut Keys<'_>) -> Option<Registry> {
    let name = keys.required(Keys::text, "name");
    let hub = name == Some(DOCKER_HUB);
    let own_api = keys.has("api");
    let api = keys.text("api");
    let tokens = hosts(keys, "token_hosts", hub, DOCKER_HUB_TOKENS);
    let suffixes = hosts(keys, "redirect_suffixes", hub, DOCKER_HUB_SUFFIXES);
    let redirects = hosts(keys, "redirect_hosts", hub, DOCKER_HUB_REDIRECTS);
    let name = name?;
    let api = match api {
        Some(api) => api,
        None if own_api => return None,
        None if hub => DOCKER_HUB_API,
        None => name,
    };
    let bare = checked(keys, "name", Registry::new(name, name, &[], &[]))
        .and_then(|_| checked(keys, "api", Registry::new(name, api, &[], &[])))?;
    let mut good = true;
    for (at, host) in &tokens {
        good &= checked(keys, at, Registry::new(name, api, &[host], &[])).is_some();
    }
    for (at, suffix) in &suffixes {
        good &= checked(keys, at, Registry::new(name, api, &[], &[suffix])).is_some();
    }
    for (at, host) in &redirects {
        good &= checked(keys, at, bare.clone().with_redirect_hosts(&[host])).is_some();
    }
    if !good {
        return None;
    }
    let tokens: Vec<&str> = tokens.iter().map(|(_, host)| *host).collect();
    let suffixes: Vec<&str> = suffixes.iter().map(|(_, suffix)| *suffix).collect();
    let redirects: Vec<&str> = redirects.iter().map(|(_, host)| *host).collect();
    let whole = Registry::new(name, api, &tokens, &suffixes)
        .and_then(|registry| registry.with_redirect_hosts(&redirects));
    checked(keys, "name", whole)
}

/// The array `key`, or `built_in` where Docker Hub's entry leaves it out.
fn hosts<'a>(
    keys: &mut Keys<'a>,
    key: &'static str,
    hub: bool,
    built_in: &[&'static str],
) -> Vec<(String, &'a str)> {
    let absent = !keys.has(key);
    let given = keys.texts(key);
    if absent && hub {
        return built_in.iter().map(|h| (key.to_owned(), *h)).collect();
    }
    given
}

/// What a library constructor gave, or its refusal as a problem of `at`.
fn checked<T, E: std::fmt::Display>(keys: &Keys<'_>, at: &str, built: Result<T, E>) -> Option<T> {
    built
        .map_err(|e| keys.problem(at, &format!("is refused: {e}")))
        .ok()
}

/// `default_registry`: Docker Hub when absent, which must then be listed.
/// An image name without a host goes there, so it is one of the list like
/// any other: no image comes from a registry the list does not show.
fn default_registry(images: &mut Keys<'_>, registries: Option<&[Registry]>) -> Option<Registry> {
    let absent = !images.has("default_registry");
    let given = images.text("default_registry");
    let name = match given {
        Some(name) => name,
        None if absent => DOCKER_HUB,
        None => return None,
    };
    let found = registries?.iter().find(|r| r.name() == name);
    if found.is_none() {
        images.problem(
            "default_registry",
            if absent {
                "is missing, and images.registries has no docker.io to be it"
            } else {
                "names no registry of images.registries"
            },
        );
    }
    found.cloned()
}

type Signatures = (Asked, Vec<Rule>, Vec<TrustKeys>, Vec<AgentExemption>);

/// `[images.signatures]`. Absent, no signature is asked of anyone. In the
/// table `default` has no default: whoever writes rules says what holds
/// for the rest.
fn signatures(images: &mut Keys<'_>, registries: Option<&[Registry]>) -> Option<Signatures> {
    let present = images.has("signatures");
    let mut keys = images.section("signatures");
    let trusts = trusts(&mut keys);
    let names: Option<Vec<&str>> = trusts
        .as_ref()
        .map(|trusts| trusts.iter().map(|t| t.name.as_str()).collect());
    let names = names.as_deref();
    let default = if present {
        asked(&mut keys, "default", "default_trust", names)
    } else {
        keys.text("default");
        keys.text("default_trust");
        Some(Asked::Off)
    };
    let rules = rules(&mut keys, registries, names);
    let agent_exemptions = agent_exemptions(&mut keys, registries);
    if let (Some(default), Some(rules), Some(trusts)) = (default, &rules, &trusts) {
        for (n, trust) in trusts.iter().enumerate() {
            let used = Asked::Required(n);
            if default != used && !rules.iter().any(|r| r.asked == used) {
                keys.problem(
                    &format!("trusts[{n}]"),
                    &format!(
                        "is named {:?} by no rule and not by default_trust, so it would check \
                         nothing",
                        trust.name
                    ),
                );
            }
        }
    }
    keys.done();
    Some((default?, rules?, trusts?, agent_exemptions?))
}

/// The keys `requirement` and `trust` of one table: a required signature
/// has a trust, and no trust stands beside an `off`.
fn asked(
    keys: &mut Keys<'_>,
    requirement: &'static str,
    trust: &'static str,
    trusts: Option<&[&str]>,
) -> Option<Asked> {
    let asked = keys.required(Keys::text, requirement);
    let named = keys.has(trust);
    let name = keys.text(trust);
    match asked? {
        "off" if named => {
            keys.problem(trust, &format!("has no use where {requirement} is \"off\""));
            None
        }
        "off" => Some(Asked::Off),
        "required" if !named => {
            keys.problem(trust, &format!("is missing: {requirement} is \"required\""));
            None
        }
        "required" => {
            let name = name?;
            let at = trusts?.iter().position(|t| *t == name);
            if at.is_none() {
                keys.problem(trust, "names no trust of images.signatures.trusts");
            }
            at.map(Asked::Required)
        }
        _ => {
            keys.problem(requirement, "must be \"off\" or \"required\"");
            None
        }
    }
}

fn rules(
    signatures: &mut Keys<'_>,
    registries: Option<&[Registry]>,
    trusts: Option<&[&str]>,
) -> Option<Vec<Rule>> {
    let entries = signatures.tables("rules")?;
    let count = entries.len();
    let mut rules = Vec::with_capacity(count);
    for mut keys in entries {
        let rule = rule(&mut keys, registries, trusts);
        keys.done();
        rules.extend(rule);
    }
    if rules.len() != count {
        return None;
    }
    // Two rules of one scope and the grammar of a prefix are the library's
    // to refuse; it names a rule by its place, which is the file's.
    let scopes = rules
        .iter()
        .map(|rule| PolicyRule {
            registry: rule.registry.clone(),
            scope: rule.scope.clone(),
            requirement: Requirement::Off,
        })
        .collect();
    checked(
        signatures,
        "rules",
        SignaturePolicy::new(Requirement::Off, scopes),
    )?;
    Some(rules)
}

fn rule(
    keys: &mut Keys<'_>,
    registries: Option<&[Registry]>,
    trusts: Option<&[&str]>,
) -> Option<Rule> {
    let registry = keys.required(Keys::text, "registry");
    let repository = keys.has("repository");
    let prefix = keys.has("repository_prefix");
    let exact = keys.text("repository");
    let below = keys.text("repository_prefix");
    let asked = asked(keys, "requirement", "trust", trusts);
    let scope = match (repository, prefix) {
        (true, true) => {
            keys.problem("repository_prefix", "must not stand beside repository");
            None
        }
        (false, false) => Some(RepoScope::Registry),
        (true, false) => exact
            .and_then(|text| checked(keys, "repository", Repository::parse(text)))
            .map(RepoScope::Exact),
        (false, true) => below.map(|text| RepoScope::Prefix(text.to_owned())),
    };
    let registry = registry?;
    if !registries?.iter().any(|r| r.name() == registry) {
        keys.problem("registry", "names no registry of images.registries");
        return None;
    }
    Some(Rule {
        registry: registry.to_owned(),
        scope: scope?,
        asked: asked?,
    })
}

/// `agent_exemptions`: absent, the Docker Official Images where Docker Hub
/// is a registry at all (ADR-032, S4); an empty list, none.
fn agent_exemptions(
    signatures: &mut Keys<'_>,
    registries: Option<&[Registry]>,
) -> Option<Vec<AgentExemption>> {
    let preset = AgentExemption::docker_official_images();
    let absent = !signatures.has("agent_exemptions");
    let given = signatures.texts("agent_exemptions");
    let listed = registries.map(|rs| rs.iter().any(|r| r.name() == preset.registry));
    if absent {
        return Some(if listed? { vec![preset] } else { Vec::new() });
    }
    let mut found = Vec::with_capacity(given.len());
    for (at, name) in given {
        if name != DOCKER_OFFICIAL_IMAGES {
            signatures.problem(&at, "must be \"docker-official-images\", the one preset");
        } else if listed == Some(false) {
            signatures.problem(
                &at,
                "is of docker.io, which images.registries does not list",
            );
        } else {
            found.push(preset.clone());
        }
    }
    checked(
        signatures,
        "agent_exemptions",
        SignaturePolicy::off().with_agent_exemptions(found.clone()),
    )?;
    Some(found)
}

fn trusts(signatures: &mut Keys<'_>) -> Option<Vec<TrustKeys>> {
    let entries = signatures.tables("trusts")?;
    let count = entries.len();
    let mut trusts: Vec<TrustKeys> = Vec::with_capacity(count);
    for mut keys in entries {
        let read = trust(&mut keys);
        if let Some(read) = read {
            if trusts.iter().any(|t| t.name == read.name) {
                keys.problem("name", "is the name of an earlier trust");
            } else {
                trusts.push(read);
            }
        }
        keys.done();
    }
    (trusts.len() == count).then_some(trusts)
}

fn trust(keys: &mut Keys<'_>) -> Option<TrustKeys> {
    let name = keys.required(Keys::text, "name");
    let files = key_files(keys);
    let keyless = keyless(keys);
    let absent = !keys.has("predicate_types");
    let listed = keys.texts("predicate_types");
    let predicate_types = if absent {
        vec![COSIGN_SIGN_PREDICATE.to_owned()]
    } else {
        listed.iter().map(|(_, text)| (*text).to_owned()).collect()
    };
    let no_log = keys.flag("no_log").unwrap_or(false);
    let claims = claims(keys);
    let certificate_claims = certificate_claims(keys);
    if !keys.has("keys") && !keys.has("root") && !keys.has("identities") {
        keys.problem(
            "keys",
            "is missing, and so is root: the trust trusts nobody",
        );
        return None;
    }
    let name = name?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    if name.is_empty() || !name.bytes().all(plain) {
        keys.problem("name", "must be letters, digits, '-' and '_'");
        return None;
    }
    Some(TrustKeys {
        name: name.to_owned(),
        keys: files?,
        keyless: keyless?,
        predicate_types,
        claims: claims?,
        certificate_claims: certificate_claims?,
        no_log,
    })
}

/// `keys`: absolute paths, each once.
fn key_files(keys: &mut Keys<'_>) -> Option<Vec<PathBuf>> {
    let present = keys.has("keys");
    let given = keys.texts("keys");
    let mut files: Vec<PathBuf> = Vec::with_capacity(given.len());
    let mut good = true;
    for (at, text) in given {
        match keys.plain_path(&at, text) {
            Some(path) if files.contains(&path) => {
                keys.problem(&at, "is in the list twice");
                good = false;
            }
            Some(path) => files.push(path),
            None => good = false,
        }
    }
    if present && good && files.is_empty() {
        keys.problem("keys", "must name a file, or be left out");
        good = false;
    }
    good.then_some(files)
}

/// `root` and `identities`, which need each other: `None` inside where
/// neither is there.
fn keyless(keys: &mut Keys<'_>) -> Option<Option<(RootName, Vec<Identity>)>> {
    let (has_root, has_identities) = (keys.has("root"), keys.has("identities"));
    let root = keys.text("root");
    let entries = keys.tables("identities");
    if !has_root {
        if has_identities {
            keys.problem("root", "is missing: identities are those of a trusted root");
            return None;
        }
        return Some(None);
    }
    let root = root.and_then(|name| {
        let root = RootName::from_name(name.as_bytes());
        if root.is_none() {
            keys.problem("root", "must be \"sigstore\" or \"github\"");
        }
        root
    });
    let entries = entries?;
    if entries.is_empty() {
        keys.problem(
            "identities",
            "is missing: a root certifies anyone, the identities say whom to trust",
        );
        return None;
    }
    let count = entries.len();
    let mut identities = Vec::with_capacity(count);
    for mut entry in entries {
        identities.extend(identity(&mut entry));
        entry.done();
    }
    (identities.len() == count).then_some(Some((root?, identities)))
}

fn identity(keys: &mut Keys<'_>) -> Option<Identity> {
    type Kind = fn(String) -> SanRule;
    let issuer = keys.required(Keys::text, "issuer");
    let sans: [(&'static str, Kind); 3] = [
        ("email", SanRule::Email),
        ("uri", SanRule::Uri),
        ("uri_prefix", SanRule::UriPrefix),
    ];
    let present = sans.iter().filter(|(key, _)| keys.has(key)).count();
    let mut found = None;
    for (key, rule) in sans {
        if let Some(text) = keys.text(key) {
            found = Some((key, rule(text.to_owned())));
        }
    }
    if present != 1 {
        keys.problem(
            "uri",
            "must be given, or email or uri_prefix in its place, exactly one of the three",
        );
        return None;
    }
    let (issuer, (key, san)) = (issuer?, found?);
    // The library has one refusal for both texts; a URI that always passes
    // beside the issuer tells which of them it is.
    checked(
        keys,
        "issuer",
        Identity::new(issuer, SanRule::Uri(String::from("x"))),
    )?;
    checked(keys, key, Identity::new(issuer, san))
}

/// The claim `exact` or `prefix`, at most one of them: `None` inside where
/// neither is there.
fn claim(
    keys: &mut Keys<'_>,
    exact: &'static str,
    prefix: &'static str,
) -> Option<Option<ClaimMatch>> {
    let both = keys.has(exact) && keys.has(prefix);
    let found = [
        (exact, ClaimMatch::Exact as fn(String) -> ClaimMatch),
        (prefix, ClaimMatch::Prefix),
    ]
    .map(|(key, kind)| {
        let present = keys.has(key);
        let rule = keys.text(key).map(|text| kind(text.to_owned()));
        match rule {
            None if present => None,
            None => Some(None),
            // Alone in a claim list, so the refusal is of this key.
            Some(rule) => checked(
                keys,
                key,
                Claims::new(None, Some(rule.clone()), None, Vec::new()),
            )
            .map(|_| Some(rule)),
        }
    });
    if both {
        keys.problem(prefix, &format!("must not stand beside {exact}"));
        return None;
    }
    let [exact, prefix] = found;
    Some(exact?.or(prefix?))
}

/// `claims`: `None` inside where the table is not there.
fn claims(trust: &mut Keys<'_>) -> Option<Option<Claims>> {
    let present = trust.has("claims");
    let mut keys = trust.section("claims");
    let builder_id = keys.text("builder_id");
    if let Some(id) = builder_id {
        checked(
            &keys,
            "builder_id",
            Claims::new(Some(id), None, None, Vec::new()),
        )?;
    }
    let repository = claim(&mut keys, "repository", "repository_prefix");
    let git_ref = claim(&mut keys, "ref", "ref_prefix");
    let entries = keys.tables("materials");
    let count = entries.as_ref().map_or(0, Vec::len);
    let mut materials = Vec::with_capacity(count);
    for mut entry in entries.into_iter().flatten() {
        materials.extend(material(&mut entry));
        entry.done();
    }
    let complete = materials.len() == count && (builder_id.is_some() || !keys.has("builder_id"));
    keys.done();
    if !present {
        return Some(None);
    }
    if !complete {
        return None;
    }
    checked(
        trust,
        "claims",
        Claims::new(builder_id, repository?, git_ref?, materials),
    )
    .map(Some)
}

fn material(keys: &mut Keys<'_>) -> Option<Material> {
    let uri = keys.required(Keys::text, "uri");
    let algorithm = keys.required(Keys::text, "algorithm");
    let digest = keys.required(Keys::text, "digest");
    let (uri, algorithm, digest) = (uri?, algorithm?, digest?);
    checked(keys, "uri", Material::new(uri, "x", "0"))?;
    checked(keys, "algorithm", Material::new(uri, algorithm, "0"))?;
    checked(keys, "digest", Material::new(uri, algorithm, digest))
}

/// `certificate_claims`: `None` inside where the table is not there.
fn certificate_claims(trust: &mut Keys<'_>) -> Option<Option<CertificateClaims>> {
    let present = trust.has("certificate_claims");
    let mut keys = trust.section("certificate_claims");
    let repository = claim(&mut keys, "repository", "repository_prefix");
    let git_ref = claim(&mut keys, "ref", "ref_prefix");
    let id = keys.text("repository_id");
    let path = keys.text("workflow_path");
    let triggers: Vec<String> = keys
        .texts("triggers")
        .into_iter()
        .map(|(_, text)| text.to_owned())
        .collect();
    let agreement = keys.flag("statement_agreement").unwrap_or(false);
    let built = if present {
        repository.zip(git_ref).and_then(|(repository, git_ref)| {
            let mut claims = checked(
                &keys,
                "triggers",
                CertificateClaims::new(repository, git_ref, triggers),
            )?;
            if let Some(id) = id {
                claims = checked(&keys, "repository_id", claims.with_repository_id(id))?;
            }
            if let Some(path) = path {
                claims = checked(&keys, "workflow_path", claims.with_workflow_path(path))?;
            }
            Some(Some(if agreement {
                claims.with_statement_agreement()
            } else {
                claims
            }))
        })
    } else {
        Some(None)
    };
    keys.done();
    built
}

#[cfg(test)]
mod tests;
