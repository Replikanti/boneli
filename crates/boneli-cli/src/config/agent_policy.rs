//! `[replica.agent]` and `[env_builder]` (ADR-112, D2): what an
//! operator lets a replica configuration an agent wrote name, and the
//! limits of an environment build.
//!
//! `[replica.agent]` is one list for two readers: the loader's
//! `LoadPolicy`, which refuses an agent's configuration that names
//! anything else, and the image store's agent pins, which
//! [`ImagePolicy::build`] makes from the same images by the store's own
//! reading of a reference, in the mode that refuses every other agent
//! pull before any request (ADR-112, D3). The two cannot drift apart.
//!
//! Every key of both tables is required and has no default: the values
//! decide what an agent may pull and reach and what a build may spend,
//! and only the operator knows them. Without `[replica.agent]` the
//! loader's policy is `LoadPolicy::default()`, which refuses every
//! configuration an agent wrote, and the store has no pins and its mode
//! is off, as before.

use boneli_agent_claude_code::{MAX_MODEL_BYTES, valid_model};
use boneli_app::{CatalogueImage, Limits, PodLimits};
use boneli_domain::{Budget, BuildBudget, MAX_BUILD_ATTEMPTS};
use boneli_oci::{AgentPin, Reference, select};
use boneli_replica_toml::LoadPolicy;

use super::{ImagePolicy, Keys};

/// The largest integer a key holds: TOML's integers are signed 64-bit.
const MAX_INTEGER: u64 = 9_223_372_036_854_775_807;

/// The platform a pin's reference is read with: the store reads the
/// registry, repository and digest of a reference the same way for every
/// platform, and a pin names those three only.
const PIN_PLATFORM: &str = "linux/amd64";

/// The seven fields of `PodLimits`, in the order the format and
/// `docs/cli.md` name them.
const POD_KEYS: [&str; 7] = [
    "memory_bytes",
    "processes",
    "cpu_millis",
    "workspace_bytes",
    "workspace_inodes",
    "tmp_bytes",
    "shm_bytes",
];

/// `[env_builder]`: the limits of one environment build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvBuilderKeys {
    /// `attempts`, `cost_micro_usd` and `duration_ms`.
    pub budget: BuildBudget,
    /// `[env_builder.job]`: the environment job.
    pub job: BuilderJob,
    /// `[env_builder.pod]`: the environment job's own pod.
    pub pod: BuilderPod,
}

/// `[env_builder.job]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderJob {
    /// `model`: claude's `--model`.
    pub model: String,
    /// `max_turns`: claude's `--max-turns`.
    pub max_turns: u32,
    /// `max_job_cost_micro_usd`: the most one job may cost, at most the
    /// build's cost.
    pub max_job_cost_micro_usd: u64,
    /// `wall_ms`, at most the build's duration, and `output_bytes`.
    pub limits: Limits,
}

/// `[env_builder.pod]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderPod {
    /// `image` and `digest`: one of `[replica.agent.images]`.
    pub image: CatalogueImage,
    /// `user`: the uid every process of the pod runs as.
    pub user: u32,
    /// The seven pod limits, which hold for a pod of one container.
    pub limits: PodLimits,
}

/// A required integer from 1 to `max`.
fn number(keys: &mut Keys<'_>, key: &'static str, max: u64) -> Option<u64> {
    keys.required(Keys::integer, key).and_then(|n| {
        let n = u64::try_from(n).ok().filter(|&n| (1..=max).contains(&n));
        if n.is_none() {
            keys.problem(key, &format!("must be an integer from 1 to {max}"));
        }
        n
    })
}

/// [`number`] of a 32-bit field.
fn small(keys: &mut Keys<'_>, key: &'static str) -> Option<u32> {
    number(keys, key, u64::from(u32::MAX)).and_then(|n| u32::try_from(n).ok())
}

/// The seven fields of `PodLimits` in `keys`, each from 1 up.
fn pod_limits(keys: &mut Keys<'_>) -> Option<PodLimits> {
    let [memory, processes, cpu, workspace, inodes, tmp, shm] = POD_KEYS;
    let memory_bytes = number(keys, memory, MAX_INTEGER);
    let processes = small(keys, processes);
    let cpu_millis = small(keys, cpu);
    let workspace_bytes = number(keys, workspace, MAX_INTEGER);
    let workspace_inodes = number(keys, inodes, MAX_INTEGER);
    let tmp_bytes = number(keys, tmp, MAX_INTEGER);
    let shm_bytes = number(keys, shm, MAX_INTEGER);
    Some(PodLimits {
        memory_bytes: memory_bytes?,
        processes: processes?,
        cpu_millis: cpu_millis?,
        workspace_bytes: workspace_bytes?,
        workspace_inodes: workspace_inodes?,
        tmp_bytes: tmp_bytes?,
        shm_bytes: shm_bytes?,
    })
}

/// The pod limits of zero everywhere: what a policy check of one entry
/// passes for the parts it does not look at.
fn no_limits() -> (PodLimits, Limits) {
    let pod = PodLimits {
        memory_bytes: 0,
        processes: 0,
        cpu_millis: 0,
        workspace_bytes: 0,
        workspace_inodes: 0,
        tmp_bytes: 0,
        shm_bytes: 0,
    };
    let command = Limits {
        wall_ms: 0,
        output_bytes: 0,
    };
    (pod, command)
}

/// Whether the replica format takes `entry` for prepare egress: the
/// loader's own rule, so a host it refuses is never in the list.
fn format_takes_egress(entry: &str) -> bool {
    let (pod, command) = no_limits();
    LoadPolicy::new(&[entry], &[], pod, command).is_ok()
}

/// Whether the replica format takes `image` and `digest` as a
/// `[[container]]` writes them, each beside a value it takes.
fn format_takes_image(image: &str, digest: &str) -> (bool, bool) {
    let (pod, command) = no_limits();
    let takes = |image: &str, digest: &str| {
        let entry = CatalogueImage {
            image: image.to_owned(),
            digest: digest.to_owned(),
        };
        LoadPolicy::new(&[], &[entry], pod, command).is_ok()
    };
    let good_digest = format!("sha256:{}", "0".repeat(64));
    (takes(image, &good_digest), takes("library/x", digest))
}

/// `[replica.agent]`, the table `agent` of `[replica]`: `None` when a key
/// of it has a problem, and `Some(None)` when the file has no such table.
pub(super) fn replica_agent(replica: &mut Keys<'_>) -> Option<Option<LoadPolicy>> {
    let present = replica.has("agent");
    let mut agent = replica.section("agent");
    if !present {
        agent.done();
        return Some(None);
    }
    let before = agent.problems.borrow().len();

    let egress = agent.required(|k, key| Some(k.texts(key)), "egress");
    let mut hosts: Vec<String> = Vec::new();
    for (at, text) in egress.unwrap_or_default() {
        match crate::egress::canonical(text) {
            Err(why) => agent.problem(&at, why),
            Ok(_) if !format_takes_egress(text) => agent.problem(
                &at,
                "must be a host name on port 443, as the replica format takes for prepare egress \
                 (ADR-058 D3)",
            ),
            Ok(host) if hosts.contains(&host) => {
                agent.problem(&at, "is in the list twice, perhaps in another case");
            }
            Ok(host) => hosts.push(host),
        }
    }

    let tables = agent.required(Keys::tables, "images");
    let mut images: Vec<CatalogueImage> = Vec::new();
    let listed = tables.as_ref().map_or(0, Vec::len);
    for (n, mut table) in tables.into_iter().flatten().enumerate() {
        let image = table.required(Keys::text, "image");
        let digest = table.required(Keys::text, "digest");
        table.done();
        let (Some(image), Some(digest)) = (image, digest) else {
            continue;
        };
        let at = format!("images[{n}]");
        let (image_ok, digest_ok) = format_takes_image(image, digest);
        if !image_ok {
            agent.problem(
                &format!("{at}.image"),
                "must be a repository name as a [[container]] writes it: 1 to 255 bytes of a-z, \
                 0-9, '.', '_', '-', '/' and a registry port, without a tag",
            );
        }
        if !digest_ok {
            agent.problem(
                &format!("{at}.digest"),
                "must be sha256: and 64 lower-case hexadecimal digits",
            );
        }
        let entry = CatalogueImage {
            image: image.to_owned(),
            digest: digest.to_owned(),
        };
        if let Some(k) = images.iter().position(|e| *e == entry) {
            agent.problem(&at, &format!("is replica.agent.images[{k}] again"));
        }
        images.push(entry);
    }
    // A missing key is told by `required` already.
    if agent.has("images") && listed == 0 {
        agent.problem(
            "images",
            "must name at least one image: with none every configuration an agent writes is \
             refused",
        );
    }

    let mut max_pod = agent.section("max_pod");
    let pod = pod_limits(&mut max_pod);
    max_pod.done();
    let mut max_command = agent.section("max_command");
    let wall_ms = number(&mut max_command, "wall_ms", MAX_INTEGER);
    let output_bytes = number(&mut max_command, "output_bytes", MAX_INTEGER);
    max_command.done();
    let failed = agent.problems.borrow().len() > before;
    agent.done();
    if failed {
        return None;
    }
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let command = Limits {
        wall_ms: wall_ms?,
        output_bytes: output_bytes?,
    };
    match LoadPolicy::new(&hosts, &images, pod?, command) {
        Ok(policy) => Some(Some(policy)),
        Err(e) => {
            replica.problem("agent", &format!("is refused by the replica format: {e}"));
            None
        }
    }
}

/// Each image of `images` as the image store's agent pin, read as the
/// store reads the reference of a pull (`Reference::parse` and `select`
/// over `policy`'s registries), so a pin matches every pull of that
/// `image` string at that digest, and of every other spelling of the same
/// registry, repository and digest (`docker.io/library/node`,
/// `registry-1.docker.io/library/node`): the same image. Only the loader
/// compares the string byte for byte. A problem names its entry of
/// `replica.agent.images`: a reference the store does not read, a
/// registry not in `images.registries`, and two entries that are one pin
/// written two ways (`library/node` and `docker.io/library/node`).
/// Entries that are the same pair twice are told where they are read.
pub(crate) fn agent_pins(
    policy: &ImagePolicy,
    images: &[CatalogueImage],
) -> Result<Vec<AgentPin>, Vec<String>> {
    let mut pins: Vec<AgentPin> = Vec::with_capacity(images.len());
    let mut problems = Vec::new();
    for (n, entry) in images.iter().enumerate() {
        let at = format!("replica.agent.images[{n}]");
        let Ok(reference) = Reference::parse(&entry.image, &entry.digest, PIN_PLATFORM) else {
            problems.push(format!("{at} is no image reference the image store reads"));
            continue;
        };
        let registry = match select(&policy.registries, &policy.default_registry, &reference) {
            Ok(registry) => registry,
            Err(_) => {
                problems.push(format!(
                    "{at} names a registry that is not in images.registries"
                ));
                continue;
            }
        };
        let pin = AgentPin {
            registry: registry.name().to_owned(),
            repository: reference.repository().as_str().to_owned(),
            digest: reference.digest().to_string(),
        };
        let same_pair = images[..n].contains(entry);
        if let Some(k) = pins.iter().position(|p| *p == pin)
            && !same_pair
        {
            problems.push(format!(
                "{at} is replica.agent.images[{k}] written another way: both are the image \
                 store's pin of {}/{}",
                pin.registry, pin.repository
            ));
        }
        pins.push(pin);
    }
    if problems.is_empty() {
        Ok(pins)
    } else {
        Err(problems)
    }
}

/// `[env_builder]`: `None` when a key of it has a problem, and
/// `Some(None)` when the file has no such table. `listed` is the
/// `[replica.agent]` that was read: `Some(None)` when the file has none,
/// `None` when it had a problem, so the pod's image is not judged against
/// a list that is not there.
pub(super) fn env_builder(
    top: &mut Keys<'_>,
    listed: Option<Option<&LoadPolicy>>,
) -> Option<Option<EnvBuilderKeys>> {
    let present = top.has("env_builder");
    let mut keys = top.section("env_builder");
    if !present {
        keys.done();
        return Some(None);
    }
    let attempts = number(&mut keys, "attempts", u64::from(MAX_BUILD_ATTEMPTS))
        .and_then(|n| u32::try_from(n).ok());
    let cost = number(&mut keys, "cost_micro_usd", MAX_INTEGER);
    let duration = number(&mut keys, "duration_ms", MAX_INTEGER);

    let mut job = keys.section("job");
    let model = job.required(Keys::text, "model").and_then(|model| {
        if valid_model(model) {
            Some(model.to_owned())
        } else {
            job.problem(
                "model",
                &format!(
                    "must be 1 to {MAX_MODEL_BYTES} bytes of printable ASCII without space, not \
                     starting with '-'"
                ),
            );
            None
        }
    });
    let max_turns = small(&mut job, "max_turns");
    let max_job_cost = number(&mut job, "max_job_cost_micro_usd", MAX_INTEGER);
    let wall_ms = number(&mut job, "wall_ms", MAX_INTEGER);
    let output_bytes = number(&mut job, "output_bytes", MAX_INTEGER);
    // One job must fit the build: a job's cap above the build's would let
    // one job alone overrun it (ADR-112, D2).
    if let (Some(job_cost), Some(cost)) = (max_job_cost, cost)
        && job_cost > cost
    {
        job.problem(
            "max_job_cost_micro_usd",
            "must be at most env_builder.cost_micro_usd, or one job alone could overrun the \
             build's cost",
        );
    }
    if let (Some(wall), Some(duration)) = (wall_ms, duration)
        && wall > duration
    {
        job.problem(
            "wall_ms",
            "must be at most env_builder.duration_ms, or one job alone could overrun the \
             build's duration",
        );
    }
    let job_ok = !(max_job_cost.zip(cost).is_some_and(|(j, c)| j > c)
        || wall_ms.zip(duration).is_some_and(|(w, d)| w > d));
    job.done();

    let mut pod = keys.section("pod");
    let image = pod.required(Keys::text, "image");
    let digest = pod.required(Keys::text, "digest");
    let user = pod.required(Keys::integer, "user").and_then(|n| {
        // `u32::MAX` is `(uid_t) -1`, which no file or process can have;
        // 0 runs as the pod's root, which the sandbox allows.
        let user = u32::try_from(n).ok().filter(|&u| u != u32::MAX);
        if user.is_none() {
            pod.problem("user", "must be a uid from 0 to 4294967294");
        }
        user
    });
    let limits = pod_limits(&mut pod).and_then(|limits| {
        // The job's pod has one container (`Environment`).
        match limits.check(1) {
            Ok(()) => Some(limits),
            Err(why) => {
                pod.problem("memory_bytes", &format!("and the other limits: {why}"));
                None
            }
        }
    });
    let image = image.zip(digest).and_then(|(image, digest)| {
        let entry = CatalogueImage {
            image: image.to_owned(),
            digest: digest.to_owned(),
        };
        match listed {
            None => None,
            Some(Some(policy)) if policy.images().contains(&entry) => Some(entry),
            Some(listed) => {
                let why = if listed.is_some() {
                    "and digest must be one of replica.agent.images, as written"
                } else {
                    "and digest must be one of replica.agent.images, and the file has no \
                     [replica.agent]"
                };
                pod.problem("image", why);
                None
            }
        }
    });
    pod.done();
    keys.done();
    Some(Some(EnvBuilderKeys {
        budget: BuildBudget {
            attempts: attempts?,
            budget: Budget {
                cost_micro_usd: cost?,
                duration_ms: duration?,
            },
        },
        job: BuilderJob {
            model: model?,
            max_turns: max_turns?,
            max_job_cost_micro_usd: max_job_cost.filter(|_| job_ok)?,
            limits: Limits {
                wall_ms: wall_ms?,
                output_bytes: output_bytes?,
            },
        },
        pod: BuilderPod {
            image: image?,
            user: user?,
            limits: limits?,
        },
    }))
}
