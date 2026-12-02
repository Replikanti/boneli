//! The shim's own Landlock domain (ADR-050, D5): file system only, applied
//! to the shim before it starts the program, so the program and every
//! process it starts inherit it.
//!
//! | Rule | Rights |
//! | --- | --- |
//! | handled | `AccessFs::all_for(abi)`; no network right, no scope |
//! | beneath `/` | execute, read a file, read a directory |
//! | beneath `/tmp`, `/dev`, `/proc`, and `/workspace` where it is mounted | every handled right |
//! | beneath `/run/boneli`, at ABI 9 and above and where it exists | connect to a Unix socket |
//!
//! Landlock checks the path of the file that is opened, so a file outside
//! the container's tree, reached through `/proc/<pid>/fd/<n>` or
//! `/proc/<pid>/exe`, matches no rule and opens for nothing; a mount
//! outside the write list is not writable. No network right is handled:
//! the agent binds and connects TCP and UDP on any loopback port, and the
//! pod's services may use abstract Unix sockets, while the network
//! namespace leaves nothing else to reach. The `/run/boneli` rule is
//! needed because ABI 9 handles connecting to a Unix socket created
//! outside the domain, which the broker sockets are; the shim connects to
//! them after it entered the domain.

use std::path::Path;

use boneli_app::BROKER_DIR;
use boneli_sys::{Abi, AccessFs, AccessNet, Ruleset, Scope};

use crate::mounts::Layout;

/// One rule: every right of `rights` beneath `path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The directory the rule is on.
    pub path: &'static str,
    /// The rights it allows.
    pub rights: AccessFs,
}

/// The rights beneath `/`: execute, read files, list directories.
pub fn read_only() -> AccessFs {
    AccessFs::EXECUTE
        .union(AccessFs::READ_FILE)
        .union(AccessFs::READ_DIR)
}

/// The first ABI that handles connecting to a Unix socket.
pub const RESOLVE_UNIX_ABI: u32 = 9;

/// The rules of the domain for `abi`; `broker_dir` says whether
/// `/run/boneli` exists.
pub fn rules(abi: Abi, layout: Layout, broker_dir: bool) -> Vec<Rule> {
    let all = AccessFs::all_for(abi);
    let mut rules = vec![Rule {
        path: "/",
        rights: read_only(),
    }];
    let mut writable = vec!["/tmp", "/dev", "/proc"];
    if layout.workspace {
        writable.push("/workspace");
    }
    rules.extend(writable.into_iter().map(|path| Rule { path, rights: all }));
    if abi.version() >= RESOLVE_UNIX_ABI && broker_dir {
        rules.push(Rule {
            path: BROKER_DIR,
            rights: AccessFs::RESOLVE_UNIX,
        });
    }
    rules
}

/// Puts this process in the domain of `rules` for `abi`.
pub fn apply(abi: Abi, rules: &[Rule]) -> Result<(), boneli_sys::Error> {
    let mut ruleset = Ruleset::new(abi, AccessFs::all_for(abi), AccessNet(0), Scope(0))?;
    for rule in rules {
        ruleset.allow_path(Path::new(rule.path), rule.rights)?;
    }
    ruleset.restrict_self()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_per_abi() {
        for version in 2..=10 {
            let abi = Abi::new(version).expect("a known ABI");
            let handled = AccessFs::all_for(abi).0;
            let want = match version {
                2 => 0x3FFF,
                3 | 4 => 0x7FFF,
                5..=8 => 0xFFFF,
                _ => 0x1FFFF,
            };
            assert_eq!(handled, want, "ABI {version}");
            // No network right and no scope at any ABI: the ruleset is
            // built with zero for both.
            for (workspace, brokers) in [(true, true), (false, true), (true, false)] {
                let got = rules(abi, Layout { workspace }, brokers);
                let paths: Vec<&str> = got.iter().map(|r| r.path).collect();
                let mut want_paths = vec!["/", "/tmp", "/dev", "/proc"];
                if workspace {
                    want_paths.push("/workspace");
                }
                if version >= 9 && brokers {
                    want_paths.push("/run/boneli");
                }
                assert_eq!(paths, want_paths, "ABI {version}");
                assert!(got.len() <= 6);
                for rule in &got {
                    let want = match rule.path {
                        "/" => 0b1101,
                        "/run/boneli" => 1 << 16,
                        _ => handled,
                    };
                    assert_eq!(rule.rights.0, want, "ABI {version} {}", rule.path);
                    assert_eq!(
                        rule.rights.0 & !handled,
                        0,
                        "a rule outside the handled set"
                    );
                }
            }
        }
    }
}
