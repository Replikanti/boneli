//! The image policy on every pull, over a registry of the test: the stores
//! here are the ones a command's own start opens from its file.

use super::*;

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use boneli_app::{ImageError, ImageOrigin, ImageRef, ImageStore, Sandbox};
use boneli_http::{Headers, RequestHead, ResponseHead, Target};
use boneli_memory::MemorySandbox;
use boneli_oci::{Digest, Stream};

use crate::config::Config;
use crate::log::tests::Lines;
use crate::sandbox::Inputs;
use crate::startup::{Runtime, start_over};
use crate::work::tests::Scratch;

const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// What the fake has at one host and target.
#[derive(Clone, Default)]
struct Content {
    /// Host and target, to the content type and the bytes.
    served: BTreeMap<(String, String), (String, Vec<u8>)>,
    /// Every request, in order: host and target.
    seen: Vec<(String, String)>,
}

/// A registry that asks for no token: a dial that answers each connection
/// on a thread of its own with what was put there, and anything else with
/// `404`.
#[derive(Clone, Default)]
pub(crate) struct FakeRegistry(Arc<Mutex<Content>>);

impl FakeRegistry {
    fn serve(&self, host: &str, target: String, kind: &str, bytes: &[u8]) {
        Mutex::lock(&self.0)
            .expect("content")
            .served
            .insert((host.to_owned(), target), (kind.to_owned(), bytes.to_vec()));
    }

    /// Serves `bytes` in `repository` as the document `name`, or the one
    /// of its digest; gives the digest.
    fn document(
        &self,
        host: &str,
        repository: &str,
        name: Option<&str>,
        kind: &str,
        bytes: &[u8],
    ) -> String {
        let digest = Digest::of(bytes).to_string();
        let name = name.unwrap_or(&digest);
        self.serve(
            host,
            format!("/v2/{repository}/manifests/{name}"),
            kind,
            bytes,
        );
        digest
    }

    fn blob(&self, host: &str, repository: &str, bytes: &[u8]) -> String {
        let digest = Digest::of(bytes).to_string();
        self.serve(
            host,
            format!("/v2/{repository}/blobs/{digest}"),
            "application/octet-stream",
            bytes,
        );
        digest
    }

    /// An image of one empty layer that nobody signed, for `platform`
    /// (`os/architecture`).
    pub(crate) fn unsigned(&self, host: &str, repository: &str, platform: &str) -> Unsigned {
        let (os, arch) = platform.split_once('/').expect("a platform");
        // Two zero blocks: a tar archive without an entry.
        let tar = vec![0u8; 1024];
        let layer = self.blob(host, repository, &tar);
        let config = format!(
            r#"{{"architecture":"{arch}","os":"{os}","rootfs":{{"type":"layers","diff_ids":["{layer}"]}}}}"#
        );
        let config_digest = self.blob(host, repository, config.as_bytes());
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"{MANIFEST}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer}","size":{}}}]}}"#,
            config.len(),
            tar.len()
        );
        let manifest_digest = self.document(host, repository, None, MANIFEST, manifest.as_bytes());
        let index = format!(
            r#"{{"schemaVersion":2,"mediaType":"{INDEX}","manifests":[{{"mediaType":"{MANIFEST}","digest":"{manifest_digest}","size":{},"platform":{{"architecture":"{arch}","os":"{os}"}}}}]}}"#,
            manifest.len()
        );
        let digest = self.document(host, repository, None, INDEX, index.as_bytes());
        Unsigned { digest, layer }
    }

    /// Every request so far, host and target.
    pub(crate) fn seen(&self) -> Vec<(String, String)> {
        Mutex::lock(&self.0).expect("content").seen.clone()
    }

    /// Whether the blob `digest` was asked for.
    pub(crate) fn asked_for(&self, digest: &str) -> bool {
        let end = format!("/blobs/{digest}");
        self.seen().iter().any(|(_, target)| target.ends_with(&end))
    }

    pub(crate) fn dial(&self) -> ImageDial {
        Box::new(self.clone())
    }
}

/// What [`FakeRegistry::unsigned`] put there.
pub(crate) struct Unsigned {
    /// The index's digest, which a reference names.
    pub(crate) digest: String,
    /// The layer's.
    pub(crate) layer: String,
}

impl Dial for FakeRegistry {
    fn dial(&self, host: &str, _: u16, _: Instant) -> io::Result<Box<dyn Stream>> {
        let (client, mut server) = UnixStream::pair()?;
        let content = Arc::clone(&self.0);
        let host = host.to_owned();
        std::thread::spawn(move || {
            // A client that says nothing ends the thread with the test.
            let _ = server.set_read_timeout(Some(Duration::from_secs(10)));
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match server.read(&mut byte) {
                    Ok(1) if head.len() < 1 << 16 => head.push(byte[0]),
                    _ => return,
                }
            }
            let limits = boneli_http::Limits::new(1 << 16, 256, 1).expect("limits");
            let head = RequestHead::parse(&head, &limits).expect("a request head");
            let Target::Origin(target) = head.target else {
                panic!("no origin target");
            };
            let found = {
                let mut content = Mutex::lock(&content).expect("content");
                content.seen.push((host.clone(), target.clone()));
                content.served.get(&(host, target)).cloned()
            };
            let (status, kind, body) = match found {
                Some((kind, body)) => (200, kind, body),
                None => (404, String::from("text/plain"), Vec::new()),
            };
            let mut response = ResponseHead::new(status);
            let mut fields = Headers::new();
            fields.append("Content-Type", kind);
            fields.append("Content-Length", body.len().to_string());
            response.headers = fields;
            let mut out = response.encode().expect("a response head");
            out.extend_from_slice(&body);
            let _ = server.write_all(&out);
        });
        Ok(Box::new(client))
    }
}

/// Docker Hub's API host.
pub(crate) const HUB: &str = "registry-1.docker.io";

/// The file of a command in `scratch`, with `images` (whole TOML lines)
/// after `images.root`, and the egress program it names.
pub(crate) fn config_text(scratch: &Scratch, images: &str) -> String {
    let dir = scratch.path().display();
    let egress = scratch.path().join("egress");
    std::fs::write(&egress, "#!/bin/sh\n").expect("write");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&egress, mode).expect("chmod");
    format!(
        "work = \"{dir}/w\"\n[store]\nroot = \"{dir}/s\"\n\
         [sandbox.linux]\nshim = \"{dir}/shim\"\n[egress]\nbinary = \"{dir}/egress\"\n\
         [trust]\nbase = \"{dir}/t\"\n[images]\nroot = \"{dir}/i\"\n{images}"
    )
}

/// The adapter of these tests: no pod is made.
pub(crate) fn memory(_: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
    Ok(Box::new(MemorySandbox::new(Vec::new())))
}

fn config(scratch: &Scratch, images: &str) -> Config {
    crate::config::parse(config_text(scratch, images).as_bytes()).expect("a configuration")
}

/// The start of `boneli check` and `boneli run` over `registry`.
pub(crate) fn started(scratch: &Scratch, images: &str, registry: &FakeRegistry) -> Runtime {
    start_over(
        &config(scratch, images),
        &[("linux", memory)],
        Some(registry.dial()),
        &Lines::log().0,
    )
    .expect("a start")
}

/// A public key file in `scratch`, as the file names it.
pub(crate) fn key(scratch: &Scratch) -> String {
    copy(scratch, "test-only-signer.pub.pem", "signer.pem")
}

/// The file `name` of `boneli-oci`'s test data, at `to` in `scratch`.
fn copy(scratch: &Scratch, name: &str, to: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = scratch.path().join(to);
    let dir = path.parent().expect("a directory");
    std::fs::create_dir_all(dir).expect("mkdir");
    std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700)).expect("chmod");
    std::fs::write(&path, data(name)).expect("write");
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).expect("chmod");
    path.display().to_string()
}

fn data(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../boneli-oci/tests/data")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `[images.signatures]` that asks everyone for a signature of `key`.
pub(crate) fn all_required(key: &str) -> String {
    format!(
        "[images.signatures]\ndefault = \"required\"\ndefault_trust = \"t\"\n\
         [[images.signatures.trusts]]\nname = \"t\"\nkeys = [\"{key}\"]\n"
    )
}

fn reference(name: &str, digest: &str) -> ImageRef {
    ImageRef {
        name: name.to_owned(),
        digest: digest.to_owned(),
        platform: String::from("linux/amd64"),
        origin: ImageOrigin::Operator,
    }
}

/// Why the pull failed.
fn failed(runtime: &Runtime, image: &ImageRef) -> String {
    match runtime.images.pull(image) {
        Err(ImageError::Failed { detail }) => detail,
        other => panic!("{}: {other:?}", image.name),
    }
}

/// A `required` rule, or the default, refuses an image nobody signed in
/// the store the start opens, and no layer is asked for. Without the keys
/// the same image is pulled, from the same registry and by the same
/// requests as before there were any.
#[test]
fn a_required_rule_refuses_an_unsigned_image() {
    const REPOSITORY: &str = "library/node";
    let pull = |images: &dyn Fn(&str) -> String| {
        let scratch = Scratch::new();
        let images = images(&key(&scratch));
        let registry = FakeRegistry::default();
        let pushed = registry.unsigned(HUB, REPOSITORY, "linux/amd64");
        let runtime = started(&scratch, &images, &registry);
        let image = reference(REPOSITORY, &pushed.digest);
        let pulled = runtime.images.pull(&image);
        (pulled, registry, pushed)
    };
    let rule = |scope: &str, trust: &str| {
        format!(
            "[[images.signatures.rules]]\nregistry = \"docker.io\"\n{scope}\
             requirement = \"required\"\ntrust = \"{trust}\"\n"
        )
    };
    let with = |rules: String| {
        move |key: &str| {
            let trust = format!("[[images.signatures.trusts]]\nname = \"t\"\nkeys = [\"{key}\"]\n");
            format!("[images.signatures]\ndefault = \"off\"\n{rules}{trust}")
        }
    };
    let covered = [
        with(rule("", "t")),
        with(rule("repository = \"library/node\"\n", "t")),
        with(rule("repository_prefix = \"library/\"\n", "t")),
    ];
    let everyone = |key: &str| all_required(key);
    let mut asked: Vec<&dyn Fn(&str) -> String> = vec![&everyone];
    asked.extend(covered.iter().map(|f| f as &dyn Fn(&str) -> String));
    for (n, images) in asked.into_iter().enumerate() {
        let (pulled, registry, pushed) = pull(images);
        let Err(ImageError::Failed { detail }) = pulled else {
            panic!("{n}: {pulled:?}");
        };
        assert!(detail.contains("signature"), "{n}: {detail}");
        assert!(!registry.asked_for(&pushed.layer), "{n}: a layer request");
        assert!(!registry.seen().is_empty());
    }
    let other = with(rule("repository_prefix = \"o/\"\n", "t"));
    let absent = |_: &str| String::new();
    let unchecked: [&dyn Fn(&str) -> String; 2] = [&absent, &other];
    for images in unchecked {
        let (pulled, registry, pushed) = pull(images);
        assert_eq!(pulled.expect("a pull").exemption, None);
        assert!(registry.asked_for(&pushed.layer));
        let signature = |(_, target): &(String, String)| {
            target.ends_with(".sig") || target.contains("/referrers/")
        };
        assert!(!registry.seen().iter().any(signature), "a signature lookup");
    }
}

/// A real keyless signature, Chainguard's on `chainguard/node`, passes
/// under the identity the file names and Sigstore's root from
/// `trust.base`, and the pull goes on to the first layer, which the
/// registry here does not have. Under another identity no layer is asked
/// for.
#[test]
fn a_real_signature_passes_the_files_trust() {
    const REPOSITORY: &str = "chainguard/node";
    const WORKFLOW: &str =
        "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/";
    for (branch, passes) in [("main", true), ("dev", false)] {
        let scratch = Scratch::new();
        let root = "t/sigstore/trusted_root.json";
        copy(&scratch, "sigstore-trusted-root.json", root);
        let registry = FakeRegistry::default();
        let index = data("chainguard-node.index.json");
        let digest = registry.document(HUB, REPOSITORY, None, INDEX, &index);
        let manifest = data("chainguard-node.amd64.json");
        registry.document(HUB, REPOSITORY, None, MANIFEST, &manifest);
        registry.blob(HUB, REPOSITORY, &data("chainguard-node.amd64-config.json"));
        registry.blob(HUB, REPOSITORY, &data("chainguard-node.payload.json"));
        registry.document(
            HUB,
            REPOSITORY,
            Some(&format!("{}.sig", digest.replace(':', "-"))),
            MANIFEST,
            &data("chainguard-node.sig.json"),
        );
        let images = format!(
            "[images.signatures]\ndefault = \"off\"\n\
             [[images.signatures.rules]]\nregistry = \"docker.io\"\n\
             repository_prefix = \"chainguard/\"\nrequirement = \"required\"\n\
             trust = \"chainguard\"\n\
             [[images.signatures.trusts]]\nname = \"chainguard\"\nroot = \"sigstore\"\n\
             [[images.signatures.trusts.identities]]\n\
             issuer = \"https://token.actions.githubusercontent.com\"\n\
             uri = \"{WORKFLOW}{branch}\"\n"
        );
        let runtime = started(&scratch, &images, &registry);
        let why = failed(&runtime, &reference(REPOSITORY, &digest));
        // The config comes first in the manifest, then the layers.
        let manifest = String::from_utf8(manifest).expect("UTF-8");
        let layer = manifest
            .split("\"sha256:")
            .nth(2)
            .and_then(|rest| rest.split('"').next())
            .expect("a layer");
        assert_eq!(
            registry.asked_for(&format!("sha256:{layer}")),
            passes,
            "{branch}: {why}"
        );
        let refused = why.contains("the signer is not a trusted identity");
        assert_eq!(refused, !passes, "{branch}: {why}");
    }
}

/// The store pulls from the file's registries and from no other: a name
/// without a host from the default one, and a host that is not listed is
/// refused without a request, Docker Hub included.
#[test]
fn images_come_from_the_listed_registries() {
    let scratch = Scratch::new();
    let registry = FakeRegistry::default();
    let pushed = registry.unsigned("api.r.example", "o/app", "linux/amd64");
    let images = "default_registry = \"r.example\"\n[[images.registries]]\n\
                  name = \"r.example\"\napi = \"api.r.example\"\n";
    let runtime = started(&scratch, images, &registry);
    for name in ["o/app", "r.example/o/app"] {
        runtime
            .images
            .pull(&reference(name, &pushed.digest))
            .expect(name);
    }
    let before = registry.seen();
    assert!(before.iter().all(|(host, _)| host == "api.r.example"));
    for name in ["docker.io/o/app", "ghcr.io/o/app"] {
        let why = failed(&runtime, &reference(name, &pushed.digest));
        assert!(why.contains("not on the allowlist"), "{why}");
    }
    assert_eq!(registry.seen(), before);
}

/// A file the policy needs and that is not there ends the start before
/// anything is made, and nothing is pulled instead.
#[test]
fn a_policy_that_cannot_be_built_ends_the_start() {
    let keyless = "[images.signatures]\ndefault = \"required\"\ndefault_trust = \"t\"\n\
                   [[images.signatures.trusts]]\nname = \"t\"\nroot = \"sigstore\"\n\
                   [[images.signatures.trusts.identities]]\nissuer = \"i\"\nuri = \"u\"\n";
    for (images, want) in [
        (
            all_required("/no/such/key.pem"),
            "images.signatures.trusts[0].keys[0] /no/such/key.pem: ",
        ),
        (
            keyless.to_owned(),
            "images.signatures.trusts root = \"sigstore\": ",
        ),
    ] {
        let scratch = Scratch::new();
        let registry = FakeRegistry::default();
        let (log, lines) = Lines::log();
        let started = start_over(
            &config(&scratch, &images),
            &[("linux", memory)],
            Some(registry.dial()),
            &log,
        );
        let Err(why) = started else {
            panic!("started");
        };
        assert!(why.starts_with(want), "{why}");
        assert_eq!(lines.events(), ["sandbox.selected"]);
        for made in ["w", "i", "s"] {
            assert!(!scratch.path().join(made).exists(), "{made}");
        }
    }
}

/// The replica configuration of `boneli-acceptance`'s node fixture.
fn fixture_replica() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../boneli-acceptance/fixtures/replica-node/replica.toml");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The `image` and `digest` of the fixture's container `name`.
fn fixture_image(replica: &str, name: &str) -> (String, String) {
    let block = replica
        .split("[[container]]")
        .find(|b| b.contains(&format!("name = \"{name}\"")))
        .expect("the container");
    let value = |key: &str| {
        let line = block
            .lines()
            .find(|l| l.starts_with(&format!("{key} = ")))
            .expect("the key");
        line.split('"').nth(1).expect("a string").to_owned()
    };
    (value("image"), value("digest"))
}

/// Acceptance criterion 4 of #339 (ADR-112, D2 and D3): one file's
/// `[replica.agent]` builds both the loader's policy and the image store's
/// pins, and an image outside its list is refused by both. The agent's
/// configuration that names `library/python` is refused by the loader
/// where the same configuration on the listed node loads; the agent's
/// pull of `library/python`, which the Docker Official Images exemption
/// covers, is refused by the store the start opens with no registry
/// request, where the listed image is pulled. Without `[replica.agent]`
/// the same pull goes to the registry and passes: the list is what
/// refuses it.
#[test]
fn onboard_policy_refuses_an_unlisted_image() {
    let replica = fixture_replica();
    let (node, node_digest) = fixture_image(&replica, "app");
    let (postgres, postgres_digest) = fixture_image(&replica, "db");
    let registry = FakeRegistry::default();
    let listed = registry.unsigned(HUB, "library/node", "linux/amd64");
    // The fake's images are byte for byte one image, so python has the
    // listed node's digest: only the repository tells them apart.
    let python = registry.unsigned(HUB, "library/python", "linux/amd64");
    assert_eq!(python.digest, listed.digest);
    let agent = format!(
        "[replica.agent]\negress = [\"registry.npmjs.org:443\"]\n\
         [[replica.agent.images]]\nimage = \"{node}\"\ndigest = \"{node_digest}\"\n\
         [[replica.agent.images]]\nimage = \"{postgres}\"\ndigest = \"{postgres_digest}\"\n\
         [[replica.agent.images]]\nimage = \"library/node\"\ndigest = \"{}\"\n\
         [replica.agent.max_pod]\nmemory_bytes = 2147483648\nprocesses = 256\n\
         cpu_millis = 2000\nworkspace_bytes = 67108864\nworkspace_inodes = 10000\n\
         tmp_bytes = 805306368\nshm_bytes = 67108864\n\
         [replica.agent.max_command]\nwall_ms = 600000\noutput_bytes = 1048576\n",
        listed.digest
    );
    let scratch = Scratch::new();
    let config = config(&scratch, &agent);

    // The loader, under the file's policy.
    let as_agent = |text: &str| boneli_app::ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Agent,
    };
    let policy = config.load_policy();
    boneli_replica_toml::load(&as_agent(&replica), &policy).expect("the listed images load");
    let unlisted = replica.replacen(
        &format!("image = \"{node}\""),
        "image = \"library/python\"",
        1,
    );
    match boneli_replica_toml::load(&as_agent(&unlisted), &policy) {
        Err(boneli_app::ReplicaError::Config { detail }) => {
            assert!(detail.starts_with("container[0]"), "{detail}");
            assert!(
                detail.contains("not in the operator's catalogue"),
                "{detail}"
            );
        }
        other => panic!("the loader took library/python: {other:?}"),
    }

    // The image store of the same file's start.
    let (log, lines) = Lines::log();
    let runtime =
        start_over(&config, &[("linux", memory)], Some(registry.dial()), &log).expect("a start");
    let logged = format!("{:?}", lines.objects()[1]);
    for said in [
        "\"agent_pins\"",
        &format!("docker.io/library/node@{}", listed.digest),
        "\"pinned_agent_images_only\"",
    ] {
        assert!(logged.contains(said), "{said}: {logged}");
    }
    let agent_ref = |name: &str, digest: &str| ImageRef {
        origin: ImageOrigin::Agent,
        ..reference(name, digest)
    };
    let pulled = runtime
        .images
        .pull(&agent_ref("library/node", &listed.digest))
        .expect("the listed image");
    assert!(pulled.exemption.is_some());
    let before = registry.seen();
    for name in ["library/python", "docker.io/library/python"] {
        let why = failed(&runtime, &agent_ref(name, &python.digest));
        assert!(
            why.contains("is not one of the operator's agent pins"),
            "{name}: {why}"
        );
    }
    // A listed repository at another digest is not listed either.
    let why = failed(&runtime, &agent_ref("library/node", &postgres_digest));
    assert!(why.contains("agent pins"), "{why}");
    assert_eq!(registry.seen(), before, "a refused pull asked the registry");
    drop(runtime);

    // The control: the same pull without `[replica.agent]`.
    let scratch = Scratch::new();
    let runtime = started(&scratch, "", &registry);
    runtime
        .images
        .pull(&agent_ref("library/python", &python.digest))
        .expect("exempted without the list");
    let asked = registry.seen();
    assert!(
        asked[before.len()..]
            .iter()
            .any(|(_, target)| target.starts_with("/v2/library/python/")),
        "{asked:?}"
    );
}
