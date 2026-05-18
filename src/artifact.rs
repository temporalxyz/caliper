use {
    anyhow::{bail, Context, Result},
    std::{fs, path::Path},
};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

pub fn read_elf_file(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read {label} {}", path.display()))?;
    validate_elf_bytes(&bytes, &format!("{label} {}", path.display()))?;
    Ok(bytes)
}

pub fn validate_elf_file(path: &Path, label: &str) -> Result<()> {
    if !path.exists() {
        bail!("{label} does not exist: {}", path.display());
    }
    if !path.is_file() {
        bail!("{label} is not a file: {}", path.display());
    }
    let bytes =
        fs::read(path).with_context(|| format!("failed to read {label} {}", path.display()))?;
    validate_elf_bytes(&bytes, &format!("{label} {}", path.display()))
}

pub fn validate_elf_bytes(bytes: &[u8], label: &str) -> Result<()> {
    if bytes.len() < ELF_MAGIC.len() {
        bail!("{label} is too small to be an ELF file");
    }
    if &bytes[..ELF_MAGIC.len()] != ELF_MAGIC {
        bail!("{label} is not an ELF file: missing ELF magic bytes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_elf_bytes;

    #[test]
    fn accepts_elf_magic() {
        validate_elf_bytes(b"\x7fELFmore bytes", "candidate").unwrap();
    }

    #[test]
    fn rejects_non_elf_bytes() {
        let err = validate_elf_bytes(b"not an elf", "candidate").unwrap_err();
        assert!(err.to_string().contains("missing ELF magic"));
    }

    #[test]
    fn rejects_too_small_artifacts() {
        let err = validate_elf_bytes(b"\x7fE", "candidate").unwrap_err();
        assert!(err.to_string().contains("too small"));
    }
}
