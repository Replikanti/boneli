//! The directory the rig's `UnixTally` (`boneli-tally-socket`, ADR-112
//! D1) makes its session sockets in: the runner's own adapter takes an
//! existing private directory whose `t<n>.sock` paths fit a socket
//! address, as the runner's process directory does.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use super::Scratch;

/// A private directory for the tally's sockets, under the scratch or, when
/// that is too deep for a socket path of 107 bytes, under the runtime
/// directory; removed when dropped, so it goes after the adapter that
/// removes its sockets.
pub struct TallyDir(PathBuf);

impl TallyDir {
    /// The directory, made afresh with mode 0700; `tag` names the
    /// fallback.
    pub fn new(scratch: &Scratch, tag: &str) -> TallyDir {
        let mut dir = scratch.path("tally");
        if dir.as_os_str().len() > 90 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            dir = base.join(format!("bacc-{tag}-{}", std::process::id()));
        }
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("the tally directory");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .expect("chmod the tally directory");
        TallyDir(dir)
    }

    /// The directory, for `UnixTallyConfig::sockets`.
    pub fn path(&self) -> PathBuf {
        self.0.clone()
    }
}

impl Drop for TallyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
