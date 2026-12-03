//! The static musl binary (ADR-050, D8): no program interpreter, no shared
//! library it needs, and the machine of this build. A static PIE has a
//! dynamic section for its own relocations, so the check reads it for
//! `DT_NEEDED` entries instead of asking for none.

use std::path::Path;

use crate::support::{BINARY_VAR, shim_binary};

/// `PT_INTERP`.
const PT_INTERP: u32 = 3;
/// `PT_DYNAMIC`.
const PT_DYNAMIC: u32 = 2;
/// `DT_NEEDED`.
const DT_NEEDED: u64 = 1;

/// What the check reads of an ELF file.
#[derive(Debug)]
pub struct Facts {
    /// `e_machine`: 62 is x86_64, 183 aarch64.
    pub machine: u16,
    /// Whether it has a program interpreter.
    pub interp: bool,
    /// Its `DT_NEEDED` entries.
    pub needed: usize,
}

impl Facts {
    pub fn is_static(&self) -> bool {
        !self.interp && self.needed == 0
    }
}

/// The facts of a little-endian ELF64 file.
pub fn elf_facts(elf: &[u8]) -> Result<Facts, String> {
    let at = |offset: usize, len: usize| -> Result<&[u8], String> {
        elf.get(offset..offset + len)
            .ok_or_else(|| format!("truncated at {offset}"))
    };
    let u16_at = |o| at(o, 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o| at(o, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let u64_at =
        |o| at(o, 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
    if at(0, 6)? != b"\x7fELF\x02\x01" {
        return Err(String::from("not a little-endian ELF64 file"));
    }
    let machine = u16_at(18)?;
    let phoff = u64_at(32)? as usize;
    let phentsize = usize::from(u16_at(54)?);
    let phnum = usize::from(u16_at(56)?);
    let mut interp = false;
    let mut needed = 0;
    for k in 0..phnum {
        let ph = phoff + k * phentsize;
        match u32_at(ph)? {
            PT_INTERP => interp = true,
            PT_DYNAMIC => {
                let offset = u64_at(ph + 8)? as usize;
                let size = u64_at(ph + 32)? as usize;
                for entry in (offset..offset + size).step_by(16) {
                    match u64_at(entry)? {
                        0 => break,
                        DT_NEEDED => needed += 1,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(Facts {
        machine,
        interp,
        needed,
    })
}

#[test]
#[ignore = "host: the static shim built for this machine, named by BONELI_SHIM_BINARY"]
fn shim_binary_is_static() {
    assert!(
        std::env::var_os(BINARY_VAR).is_some_and(|v| !v.is_empty()),
        "{BINARY_VAR} must name the static shim (cargo build --release -p boneli-shim --target <arch>-unknown-linux-musl)"
    );
    let path = shim_binary();
    let facts = elf_facts(&std::fs::read(&path).expect("read the shim")).expect("an ELF file");
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    assert_eq!(facts.machine, machine, "{}", path.display());
    assert!(
        !facts.interp,
        "{} has a program interpreter",
        path.display()
    );
    assert_eq!(facts.needed, 0, "{} needs shared libraries", path.display());
    // The check itself: this test binary is dynamic wherever it is built
    // for glibc.
    if cfg!(target_env = "gnu") {
        let own = elf_facts(&std::fs::read(Path::new("/proc/self/exe")).expect("read self"))
            .expect("an ELF file");
        assert!(own.interp && own.needed > 0, "{own:?}");
    }
}
