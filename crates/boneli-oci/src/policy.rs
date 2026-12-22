//! The signature policy (ADR-029, S4): which images must carry a trusted
//! signature before the store unpacks them.
//!
//! Two modes, [`Requirement::Off`] and [`Requirement::Required`], no
//! "optional": whoever chooses the digest would choose an unsigned image,
//! and anyone who can push could block an unsigned one by attaching junk.
//! Rules are keyed by registry, exactly [`Registry::name`](crate::Registry::name),
//! and by repository: the whole registry, one repository exactly, or a
//! prefix that ends in `/`. The most specific rule wins: an exact
//! repository over any prefix, a longer prefix over a shorter one, a prefix
//! over the registry-wide rule, and that over the default, which is `Off`
//! in [`SignaturePolicy::off`]. A repository is matched as written, as
//! ADR-009 D9 reads it: `node` is not `library/node`.
//!
//! A reference an agent chose is decided more strictly (ADR-032,
//! [`SignaturePolicy::decide`]): it is checked under the `Required` rule
//! that covers it, or let through by an operator [`AgentExemption`] that
//! names its repository or a prefix of it, and refused otherwise. An
//! exemption never lifts a `Required` rule, and `Off` rules do not apply
//! to the agent at all: neither as an exemption nor by shadowing a
//! `Required` rule that covers the repository.
//!
//! The operator's catalogue pairs can be pinned in the store
//! ([`AgentPin`], [`SignaturePolicy::with_agent_pins`], ADR-072 D15): an
//! agent's reference to exactly a pinned registry, repository and digest
//! is served from the kept documents as the operator's own reference is,
//! so its warm pull makes no request. A pin decides nothing:
//! [`SignaturePolicy::decide`] does not read it.
//!
//! In the mode of [`SignaturePolicy::with_pinned_agent_images_only`]
//! (ADR-112, D3) the pins are also the whole list of agent images: the
//! store refuses an agent's reference outside them before any request,
//! so no exemption admits an image the operator did not list, and a
//! pinned one is still admitted only by `decide`.

use std::sync::Arc;

use boneli_app::ImageOrigin;
use boneli_sigstore::Trust;

use crate::error::Error;
use crate::reference::{Digest, Repository};

/// What a matching rule asks of an image.
#[derive(Clone, Debug)]
pub enum Requirement {
    /// No signature check: the request sequence of ADR-009.
    Off,
    /// Only an image a candidate signature verifies for under this trust
    /// is unpacked; errors, absences and caps never let it pass. A trust
    /// with provenance claims (`Trust::with_claims`) admits only SLSA v1
    /// statements and, when its predicate list names it, SLSA v0.2 ones,
    /// from referrers and from cosign `.att`, that meet them (ADR-031,
    /// ADR-036); one with Fulcio certificate claims
    /// (`Trust::with_certificate_claims`) admits only keyless signatures,
    /// `.sig` layers and `.att` included, whose leaf meets them (ADR-034).
    Required(Arc<Trust>),
}

/// The repositories of a registry a rule applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoScope {
    /// Every repository of the registry.
    Registry,
    /// This repository, as written.
    Exact(Repository),
    /// Every repository whose path starts with this prefix, which ends in
    /// `/` and whose components follow the repository grammar of D9.
    Prefix(String),
}

/// One rule: a registry, a scope in it and the requirement.
#[derive(Clone, Debug)]
pub struct PolicyRule {
    /// The registry's name, as [`Registry::name`](crate::Registry::name)
    /// gives it (`docker.io`).
    pub registry: String,
    /// The repositories.
    pub scope: RepoScope,
    /// What the rule asks.
    pub requirement: Requirement,
}

/// The repositories of a registry an agent exemption names (ADR-032):
/// one repository or a prefix, never a whole registry, because the agent
/// can choose any namespace of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExemptScope {
    /// This repository, as written.
    Exact(Repository),
    /// Every repository whose path starts with this prefix, which ends in
    /// `/` and whose components follow the repository grammar of D9.
    Prefix(String),
}

impl ExemptScope {
    /// A trailing `/` makes a prefix, anything else one repository; both
    /// must follow the repository grammar of D9 (`Error::InvalidPolicy`).
    pub fn parse(text: &str) -> Result<ExemptScope, Error> {
        if text.ends_with('/') {
            check_prefix(text)
                .map_err(|why| Error::InvalidPolicy(format!("exemption prefix {text:?} {why}")))?;
            return Ok(ExemptScope::Prefix(text.to_owned()));
        }
        Repository::parse(text)
            .map(ExemptScope::Exact)
            .map_err(|e| Error::InvalidPolicy(format!("exemption scope {text:?}: {e}")))
    }

    /// The scope as written: a repository never ends in `/`, a prefix
    /// always does, so the text alone says which it is.
    pub fn as_str(&self) -> &str {
        match self {
            ExemptScope::Exact(repo) => repo.as_str(),
            ExemptScope::Prefix(prefix) => prefix,
        }
    }
}

/// An operator exemption for references an agent chose (ADR-032): images
/// of `scope` in `registry` pass without a signature check unless a
/// `Required` rule covers them, and every pull that it admits reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentExemption {
    /// The registry's name, as [`Registry::name`](crate::Registry::name)
    /// gives it (`docker.io`).
    pub registry: String,
    /// The repositories.
    pub scope: ExemptScope,
}

impl AgentExemption {
    /// The documented first-stack configuration (ADR-032, S4): the
    /// Docker Official Images, `docker.io` with the prefix `library/`.
    pub fn docker_official_images() -> AgentExemption {
        AgentExemption {
            registry: "docker.io".to_owned(),
            scope: ExemptScope::Prefix("library/".to_owned()),
        }
    }
}

/// An image of the operator's catalogue (ADR-072, D2), pinned in the
/// store (ADR-072, D15): the operator's statement that `repository` of
/// `registry` holds `digest`. An agent's reference to exactly this triple
/// is served from the kept documents, as the operator's own reference is
/// (ADR-009, D8), so a warm pull of it makes no request; every other
/// agent reference still fetches the document it names from its own
/// repository (ADR-032, S6). A pin admits nothing: the reference still
/// needs the `Required` rule or the exemption that [`SignaturePolicy::decide`]
/// gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPin {
    /// The registry's name, as [`Registry::name`](crate::Registry::name)
    /// gives it (`docker.io`).
    pub registry: String,
    /// The repository, as written.
    pub repository: String,
    /// The digest, `sha256:` and 64 lowercase hex digits.
    pub digest: String,
}

/// How a pull goes on under the policy (ADR-032).
#[derive(Clone, Copy, Debug)]
pub enum Decision<'p> {
    /// No signature check: the request sequence of ADR-009.
    Unchecked,
    /// Checked under this trust before any layer is requested (ADR-029).
    Required(&'p Arc<Trust>),
    /// An agent's reference that this exemption lets through unchecked;
    /// the pull reports it.
    Exempted(&'p AgentExemption),
    /// An agent's reference that no `Required` rule and no exemption
    /// covers: refused before any request.
    Refused,
}

/// Whether `prefix` ends in `/` and its components follow the repository
/// grammar of D9; the reason otherwise.
fn check_prefix(prefix: &str) -> Result<(), &'static str> {
    let path = prefix.strip_suffix('/').ok_or("does not end in /")?;
    Repository::parse(path)
        .map(|_| ())
        .map_err(|_| "is not repository components joined by /")
}

/// How specific a prefix is for `path`, higher is more specific: one more
/// than its length where `path` starts with it.
fn prefix_rank(path: &str, prefix: &str) -> Option<usize> {
    path.starts_with(prefix).then(|| prefix.len() + 1)
}

/// How specific a rule's scope is for `repository`, higher is more
/// specific: the registry-wide rule 0, a prefix one more than its length,
/// an exact rule above every prefix; `None` where it does not apply.
fn rule_rank(scope: &RepoScope, repository: &Repository) -> Option<usize> {
    match scope {
        RepoScope::Registry => Some(0),
        RepoScope::Prefix(prefix) => prefix_rank(repository.as_str(), prefix),
        RepoScope::Exact(repo) => (repo == repository).then_some(usize::MAX),
    }
}

/// A checked [`AgentPin`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pin {
    registry: String,
    repository: Repository,
    digest: Digest,
}

/// The rules, the default, the agent exemptions and the agent pins
/// (module doc).
#[derive(Clone, Debug)]
pub struct SignaturePolicy {
    default: Requirement,
    rules: Vec<PolicyRule>,
    exemptions: Vec<AgentExemption>,
    pins: Vec<Pin>,
    pinned_only: bool,
}

impl SignaturePolicy {
    /// No rule and the default `Off`: no image is checked.
    pub fn off() -> SignaturePolicy {
        SignaturePolicy {
            default: Requirement::Off,
            rules: Vec::new(),
            exemptions: Vec::new(),
            pins: Vec::new(),
            pinned_only: false,
        }
    }

    /// A policy. Refused (`Error::InvalidPolicy`): two rules with the same
    /// registry and scope, and a prefix that does not end in `/` or whose
    /// components break the repository grammar of D9. A `Trust` is never
    /// empty (`Trust::new` refuses one with neither keys nor a keyless
    /// part). Whether each rule's registry is configured is checked by
    /// `OciImageStore::open`.
    pub fn new(default: Requirement, rules: Vec<PolicyRule>) -> Result<SignaturePolicy, Error> {
        for (i, rule) in rules.iter().enumerate() {
            if let RepoScope::Prefix(prefix) = &rule.scope {
                check_prefix(prefix).map_err(|why| {
                    Error::InvalidPolicy(format!(
                        "the prefix of rule {i} for {} {why}",
                        rule.registry
                    ))
                })?;
            }
            if rules
                .iter()
                .take(i)
                .any(|r| r.registry == rule.registry && r.scope == rule.scope)
            {
                return Err(Error::InvalidPolicy(format!(
                    "rule {i} for {} has the scope of an earlier rule",
                    rule.registry
                )));
            }
        }
        Ok(SignaturePolicy {
            default,
            rules,
            exemptions: Vec::new(),
            pins: Vec::new(),
            pinned_only: false,
        })
    }

    /// The same policy with these agent exemptions in place of any
    /// earlier ones (ADR-032). Refused (`Error::InvalidPolicy`): two
    /// exemptions with the same registry and scope, and a prefix that does
    /// not end in `/` or whose components break the repository grammar of
    /// D9. Whether each exemption's registry is configured is checked by
    /// `OciImageStore::open`. An empty list admits no agent reference
    /// outside a `Required` rule.
    pub fn with_agent_exemptions(
        mut self,
        exemptions: Vec<AgentExemption>,
    ) -> Result<SignaturePolicy, Error> {
        for (i, exemption) in exemptions.iter().enumerate() {
            if let ExemptScope::Prefix(prefix) = &exemption.scope {
                check_prefix(prefix).map_err(|why| {
                    Error::InvalidPolicy(format!(
                        "the prefix of agent exemption {i} for {} {why}",
                        exemption.registry
                    ))
                })?;
            }
            if exemptions.iter().take(i).any(|e| e == exemption) {
                return Err(Error::InvalidPolicy(format!(
                    "agent exemption {i} for {} has the scope of an earlier one",
                    exemption.registry
                )));
            }
        }
        self.exemptions = exemptions;
        Ok(self)
    }

    /// The same policy with these agent pins in place of any earlier ones
    /// (ADR-072, D15). The repository is read by the repository grammar of
    /// D9 and the digest as `sha256:` and 64 lowercase hex digits, as a
    /// reference's are, and nothing is normalized: a pin of `node` is not
    /// one of `library/node`. Refused (`Error::InvalidPolicy`): a
    /// repository or digest that breaks them, a blank registry, and a
    /// triple given twice. Whether each pin's registry is configured is
    /// checked by `OciImageStore::open`. An empty list pins nothing.
    pub fn with_agent_pins(mut self, pins: Vec<AgentPin>) -> Result<SignaturePolicy, Error> {
        let mut checked: Vec<Pin> = Vec::with_capacity(pins.len());
        for (i, pin) in pins.into_iter().enumerate() {
            if pin.registry.trim().is_empty() {
                return Err(Error::InvalidPolicy(format!(
                    "agent pin {i} names no registry"
                )));
            }
            let repository = Repository::parse(&pin.repository).map_err(|e| {
                Error::InvalidPolicy(format!("the repository of agent pin {i}: {e}"))
            })?;
            let digest = Digest::parse(&pin.digest)
                .map_err(|e| Error::InvalidPolicy(format!("the digest of agent pin {i}: {e}")))?;
            let pin = Pin {
                registry: pin.registry,
                repository,
                digest,
            };
            if checked.contains(&pin) {
                return Err(Error::InvalidPolicy(format!(
                    "agent pin {i} for {} repeats an earlier one",
                    pin.registry
                )));
            }
            checked.push(pin);
        }
        self.pins = checked;
        Ok(self)
    }

    /// The same policy in the mode that pulls only pinned agent images
    /// (ADR-112, D3): an agent's reference whose registry, repository and
    /// digest are not exactly one of the pins is refused before any
    /// request, whatever rule or exemption covers it, so the Docker
    /// Official Images exemption admits no unlisted image. A pinned
    /// reference is still admitted only by [`SignaturePolicy::decide`],
    /// and the operator's references are not read. With no pin every
    /// agent reference is refused. The mode stays on through later
    /// `with_*` calls.
    pub fn with_pinned_agent_images_only(mut self) -> SignaturePolicy {
        self.pinned_only = true;
        self
    }

    /// Whether the policy pulls only pinned agent images (ADR-112, D3).
    pub fn pinned_agent_images_only(&self) -> bool {
        self.pinned_only
    }

    /// Whether the operator pinned exactly this registry, repository and
    /// digest (ADR-072, D15).
    pub(crate) fn pinned(&self, registry: &str, repository: &Repository, digest: &Digest) -> bool {
        self.pins
            .iter()
            .any(|p| p.registry == registry && p.repository == *repository && p.digest == *digest)
    }

    /// The registry names the rules, the agent exemptions and the agent
    /// pins use.
    pub(crate) fn registries(&self) -> impl Iterator<Item = &str> {
        self.rules
            .iter()
            .map(|r| r.registry.as_str())
            .chain(self.exemptions.iter().map(|e| e.registry.as_str()))
            .chain(self.pins.iter().map(|p| p.registry.as_str()))
    }

    /// How a pull of `repository` of the registry named `registry` goes
    /// on, for a reference chosen by `origin` (ADR-032). The operator's
    /// reference gets [`SignaturePolicy::requirement`]. The agent's
    /// reference ignores `Off` rules: it is checked under the most
    /// specific `Required` rule that covers it, or the default when that
    /// is `Required`, so an operator's `Off` rule never shadows a
    /// `Required` one for the agent; otherwise it gets the most specific
    /// exemption of the registry that covers it (an exact one over a
    /// longer prefix, a longer prefix over a shorter one) or `Refused`.
    pub fn decide(
        &self,
        registry: &str,
        repository: &Repository,
        origin: ImageOrigin,
    ) -> Decision<'_> {
        if origin == ImageOrigin::Operator {
            return match self.requirement(registry, repository) {
                Requirement::Required(trust) => Decision::Required(trust),
                Requirement::Off => Decision::Unchecked,
            };
        }
        let required = self
            .rules
            .iter()
            .filter(|r| r.registry == registry)
            .filter_map(|r| match &r.requirement {
                Requirement::Required(trust) => rule_rank(&r.scope, repository).map(|k| (k, trust)),
                Requirement::Off => None,
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, trust)| trust);
        if let Some(trust) = required {
            return Decision::Required(trust);
        }
        if let Requirement::Required(trust) = &self.default {
            return Decision::Required(trust);
        }
        let path = repository.as_str();
        let rank = |scope: &ExemptScope| -> Option<usize> {
            match scope {
                ExemptScope::Prefix(prefix) => prefix_rank(path, prefix),
                ExemptScope::Exact(repo) => (repo == repository).then_some(usize::MAX),
            }
        };
        self.exemptions
            .iter()
            .filter(|e| e.registry == registry)
            .filter_map(|e| rank(&e.scope).map(|rank| (rank, e)))
            .max_by_key(|(rank, _)| *rank)
            .map_or(Decision::Refused, |(_, e)| Decision::Exempted(e))
    }

    /// The requirement for `repository` of the registry named `registry`
    /// (module doc).
    pub fn requirement(&self, registry: &str, repository: &Repository) -> &Requirement {
        self.rules
            .iter()
            .filter(|r| r.registry == registry)
            .filter_map(|r| rule_rank(&r.scope, repository).map(|rank| (rank, &r.requirement)))
            .max_by_key(|(rank, _)| *rank)
            .map_or(&self.default, |(_, requirement)| requirement)
    }
}
