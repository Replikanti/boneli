//! The replica configuration of `docs/cases.md`'s example loads in the
//! replica format (ADR-058) under the default policy, so the documented
//! case is complete. The cases adapter reads the file as bytes only
//! (ADR-100, D5); this root holds the format's loader.

use std::path::Path;

use boneli_app::{ImageOrigin, ReplicaConfig};
use boneli_replica_toml::config::{LoadPolicy, load};

#[test]
fn documented_case_replica_loads() {
    let doc =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cases.md"))
            .expect("docs/cases.md");
    let start = doc
        .find("```toml case-0001/replica.toml\n")
        .expect("the example's replica block");
    let body = &doc[start..];
    let body = &body[body.find('\n').expect("line") + 1..];
    let body = &body[..body.find("\n```").expect("end") + 1];
    let config = ReplicaConfig {
        bytes: body.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    };
    if let Err(e) = load(&config, &LoadPolicy::default()) {
        panic!("the example's replica configuration does not load: {e:?}");
    }
}
