use {
    crate::{artifact::validate_elf_bytes, fixture::TransactionFixture},
    anyhow::{anyhow, Context, Result},
    sha2::{Digest, Sha256},
    solana_address::Address,
    solana_loader_v3_interface::state::UpgradeableLoaderState,
    std::{fs, path::Path},
};

#[derive(Debug, Clone)]
pub struct ExportedProgram {
    pub program_id: String,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ExtractedProgramElf {
    pub program_id: String,
    pub elf: Vec<u8>,
    pub sha256: String,
}

pub fn export_program_elf(
    fixture_bytes: &[u8],
    program_id: &str,
    output: &Path,
) -> Result<ExportedProgram> {
    let requested: Address = program_id
        .parse()
        .with_context(|| format!("invalid program id {program_id}"))?;
    let fixture = TransactionFixture::deserialize(fixture_bytes)?;
    let extracted = extract_program_elf(&fixture, requested)?;

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create export directory {}", parent.display()))?;
    }
    fs::write(output, &extracted.elf)
        .with_context(|| format!("failed to write {}", output.display()))?;

    Ok(ExportedProgram {
        program_id: extracted.program_id,
        bytes: extracted.elf.len(),
        sha256: extracted.sha256,
    })
}

pub fn extract_program_elf(
    fixture: &TransactionFixture,
    requested: Address,
) -> Result<ExtractedProgramElf> {
    let program = fixture
        .programs
        .iter()
        .find(|program| Address::new_from_array(program.program_id) == requested)
        .ok_or_else(|| anyhow!("fixture does not contain loader-v3 program {requested}"))?;

    let programdata = program
        .programdata
        .inline_bytes()
        .ok_or_else(|| anyhow!("program {requested} is hash-only in this fixture"))?;
    let meta_len = UpgradeableLoaderState::size_of_programdata_metadata();
    let elf = programdata
        .get(meta_len..)
        .ok_or_else(|| anyhow!("programdata for {requested} is too small"))?;
    validate_elf_bytes(elf, &format!("programdata for {requested}"))?;

    Ok(ExtractedProgramElf {
        program_id: requested.to_string(),
        elf: elf.to_vec(),
        sha256: hex::encode(Sha256::digest(elf)),
    })
}
