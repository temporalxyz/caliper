use {
    crate::fixture::{
        FixtureAccount, FixtureBlob, FixtureProgramData, FixtureSysvar, PubkeyBytes,
        TransactionFixture,
    },
    crate::oracle::OraclePolicy,
    crate::report::{
        ComputeUnitReport, MatchReport, PostAccountMismatch, PostAccountReport,
        ProgramComputeUnitReport, ReplacementReport, ReplayReport, RunMode,
    },
    crate::{artifact::read_elf_file, export::extract_program_elf},
    agave_feature_set::FeatureSet,
    anyhow::{anyhow, bail, Context, Result},
    litesvm::LiteSVM,
    sha2::{Digest, Sha256},
    solana_account::{Account, AccountSharedData, WritableAccount},
    solana_address::Address,
    solana_address_lookup_table_interface::state::{
        AddressLookupTable, LookupTableMeta, LOOKUP_TABLE_META_SIZE,
    },
    solana_hash::Hash,
    solana_loader_v3_interface::{get_program_data_address, state::UpgradeableLoaderState},
    solana_loader_v4_interface::state::LoaderV4State,
    solana_message::VersionedMessage,
    solana_rent::Rent,
    solana_sdk_ids::{
        address_lookup_table, bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, loader_v4,
        native_loader, sysvar,
    },
    solana_transaction::versioned::VersionedTransaction,
    solana_transaction_context::TransactionReturnData,
    solana_transaction_error::TransactionError,
    std::{
        borrow::Cow,
        collections::BTreeMap,
        fs::{self, OpenOptions},
        io::Write,
        path::{Path, PathBuf},
    },
};

#[derive(Debug, Clone)]
pub struct ProgramReplacement {
    pub program_id: Address,
    pub source: ProgramReplacementSource,
}

#[derive(Debug, Clone)]
pub enum ProgramReplacementSource {
    ElfPath(PathBuf),
    FixtureCurrent { dump_dir: Option<PathBuf> },
}

impl ProgramReplacement {
    pub fn parse(spec: &str) -> Result<Self> {
        let (program_id, path) = spec
            .split_once(':')
            .ok_or_else(|| anyhow!("expected --replace-program <PROGRAM_ID>:<ELF_PATH>"))?;
        let program_id = program_id
            .parse()
            .with_context(|| format!("invalid replacement program id {program_id}"))?;
        Ok(Self::elf_path(program_id, PathBuf::from(path)))
    }

    pub fn elf_path(program_id: Address, path: PathBuf) -> Self {
        Self {
            program_id,
            source: ProgramReplacementSource::ElfPath(path),
        }
    }

    pub fn current(program_id: Address, dump_dir: Option<PathBuf>) -> Self {
        Self {
            program_id,
            source: ProgramReplacementSource::FixtureCurrent { dump_dir },
        }
    }
}

pub struct ReplayInput<'a> {
    pub signature: &'a str,
    pub fixture_bytes: &'a [u8],
    pub fixture_sha256: &'a str,
    pub replacements: &'a [ProgramReplacement],
    pub mode: RunMode,
    pub oracle: &'a OraclePolicy,
}

pub fn replay_fixture(input: ReplayInput<'_>) -> Result<ReplayReport> {
    let fixture = TransactionFixture::deserialize(input.fixture_bytes)
        .with_context(|| format!("failed to decode fixture {}", input.signature))?;
    let expected_status = expected_status(&fixture)?;
    let versioned_tx: VersionedTransaction = bincode::deserialize(&fixture.transaction)
        .with_context(|| format!("failed to decode transaction {}", input.signature))?;

    let mut svm = build_svm(&fixture)?;
    install_synthetic_alt_accounts(&mut svm, &fixture, &versioned_tx)?;
    let replacement_reports = apply_program_replacements(&mut svm, &fixture, input.replacements)?;
    svm.rebuild_caches()
        .context("failed to rebuild LiteSVM caches from fixture accounts")?;
    restore_historical_native_loader_accounts(&mut svm, &fixture)?;

    let execution = svm.send_transaction(versioned_tx);
    let (actual_status, meta) = match execution {
        Ok(meta) => (Ok(()), meta),
        Err(failed) => (Err(failed.err), failed.meta),
    };

    let status = MatchReport {
        matched: actual_status == expected_status,
        expected: format!("{expected_status:?}"),
        actual: format!("{actual_status:?}"),
    };

    let actual_return_data = meta.return_data;
    let return_data = MatchReport {
        matched: return_data_matches(&fixture, &actual_return_data),
        expected: format_return_data(
            &address_from_penrose(&fixture.result.return_data_program),
            &fixture.result.return_data,
        ),
        actual: format_return_data(&actual_return_data.program_id, &actual_return_data.data),
    };

    let post_mismatches = post_account_mismatches(&svm, &fixture)?;
    let (compute_units_matched, compute_units_policy) = input.oracle.compute_units.evaluate(
        fixture.result.compute_units_consumed,
        meta.compute_units_consumed,
    );
    let compute_units = ComputeUnitReport {
        scope: "transaction".to_string(),
        matched: compute_units_matched,
        policy: compute_units_policy,
        expected: fixture.result.compute_units_consumed,
        actual: meta.compute_units_consumed,
        delta: i128::from(meta.compute_units_consumed)
            - i128::from(fixture.result.compute_units_consumed),
    };

    Ok(ReplayReport {
        mode: input.mode,
        signature: input.signature.to_string(),
        slot: fixture.slot,
        schema_version: fixture.schema_version,
        fixture_sha256: input.fixture_sha256.to_string(),
        replacements: replacement_reports,
        status,
        compute_units,
        program_compute_units: program_compute_units_from_logs(&meta.logs),
        return_data,
        post_accounts: PostAccountReport {
            matched: post_mismatches.is_empty(),
            checked: fixture.post_accounts.len(),
            mismatches: post_mismatches,
        },
    })
}

fn program_compute_units_from_logs(logs: &[String]) -> Vec<ProgramComputeUnitReport> {
    let mut by_program = BTreeMap::<String, u64>::new();
    for log in logs {
        let Some((program, consumed)) = parse_program_compute_log(log) else {
            continue;
        };
        *by_program.entry(program).or_default() += consumed;
    }
    by_program
        .into_iter()
        .map(|(program_id, consumed)| ProgramComputeUnitReport {
            program_id,
            consumed,
        })
        .collect()
}

fn parse_program_compute_log(log: &str) -> Option<(String, u64)> {
    let rest = log.strip_prefix("Program ")?;
    let (program, rest) = rest.split_once(" consumed ")?;
    let (consumed, _) = rest.split_once(" of ")?;
    Some((program.to_string(), consumed.parse().ok()?))
}

fn build_svm(fixture: &TransactionFixture) -> Result<LiteSVM> {
    let mut svm = LiteSVM::default()
        .with_feature_set(feature_set_from_fixture(&fixture.enabled_features))
        .with_builtins()
        .with_sigverify(false)
        .with_blockhash_check(false)
        .with_transaction_history(0)
        .with_log_bytes_limit(None);

    svm.set_latest_blockhash(hash_from_bytes(fixture.recent_blockhash));

    for account in &fixture.pre_accounts {
        svm.set_account_no_checks(
            address_from_penrose(&account.pubkey),
            fixture_account_to_shared(account)?,
        );
    }

    for sysvar_account in fixture.sysvars.iter() {
        svm.set_account_no_checks(
            address_from_penrose(&sysvar_account.sysvar_id),
            fixture_sysvar_to_shared(sysvar_account),
        );
    }

    let rent = extract_rent(&fixture.sysvars);
    for program in &fixture.programs {
        svm.set_account_no_checks(
            get_program_data_address(&address_from_penrose(&program.program_id)),
            fixture_programdata_to_shared(program, &rent)?,
        );
    }

    Ok(svm)
}

fn install_synthetic_alt_accounts(
    svm: &mut LiteSVM,
    fixture: &TransactionFixture,
    tx: &VersionedTransaction,
) -> Result<()> {
    let VersionedMessage::V0(message) = &tx.message else {
        return Ok(());
    };

    let mut writable = fixture.alt_writable.iter();
    let mut readonly = fixture.alt_readonly.iter();
    let rent = extract_rent(&fixture.sysvars);

    for lookup in &message.address_table_lookups {
        if svm.get_account(&lookup.account_key).is_some() {
            for _ in &lookup.writable_indexes {
                writable.next();
            }
            for _ in &lookup.readonly_indexes {
                readonly.next();
            }
            continue;
        }

        let max_index = lookup
            .writable_indexes
            .iter()
            .chain(lookup.readonly_indexes.iter())
            .copied()
            .max()
            .map(usize::from)
            .unwrap_or(0);
        let mut addresses = vec![Address::default(); max_index + 1];

        for index in &lookup.writable_indexes {
            let address = writable.next().ok_or_else(|| {
                anyhow!(
                    "fixture has fewer writable ALT addresses than message lookups for {}",
                    lookup.account_key
                )
            })?;
            addresses[usize::from(*index)] = address_from_penrose(address);
        }

        for index in &lookup.readonly_indexes {
            let address = readonly.next().ok_or_else(|| {
                anyhow!(
                    "fixture has fewer readonly ALT addresses than message lookups for {}",
                    lookup.account_key
                )
            })?;
            addresses[usize::from(*index)] = address_from_penrose(address);
        }

        let table = AddressLookupTable {
            meta: LookupTableMeta {
                deactivation_slot: u64::MAX,
                last_extended_slot: fixture.slot.saturating_sub(1),
                last_extended_slot_start_index: 0,
                authority: None,
                _padding: 0,
            },
            addresses: Cow::Owned(addresses),
        };
        let data = table.serialize_for_tests().map_err(|err| {
            anyhow!(
                "failed to serialize synthetic ALT {}: {err}",
                lookup.account_key
            )
        })?;
        if data.len() < LOOKUP_TABLE_META_SIZE {
            bail!(
                "synthetic ALT {} serialized to invalid data",
                lookup.account_key
            );
        }

        svm.set_account_no_checks(
            lookup.account_key,
            AccountSharedData::from(Account {
                lamports: rent.minimum_balance(data.len()).max(1),
                data,
                owner: address_lookup_table::id(),
                executable: false,
                rent_epoch: 0,
            }),
        );
    }

    if writable.next().is_some() || readonly.next().is_some() {
        bail!("fixture contains ALT addresses that were not consumed by the transaction message");
    }

    Ok(())
}

fn restore_historical_native_loader_accounts(
    svm: &mut LiteSVM,
    fixture: &TransactionFixture,
) -> Result<()> {
    for account in &fixture.pre_accounts {
        if address_from_penrose(&account.owner) == native_loader::id() {
            svm.set_account_no_checks(
                address_from_penrose(&account.pubkey),
                fixture_account_to_shared(account)?,
            );
        }
    }
    Ok(())
}

fn apply_program_replacements(
    svm: &mut LiteSVM,
    fixture: &TransactionFixture,
    replacements: &[ProgramReplacement],
) -> Result<Vec<ReplacementReport>> {
    let rent = extract_rent(&fixture.sysvars);
    let mut reports = Vec::with_capacity(replacements.len());

    for replacement in replacements {
        let materialized = materialize_replacement(replacement, fixture)?;
        let historical_elf_sha256 = extract_program_elf(fixture, replacement.program_id)
            .map(|program| program.sha256)
            .ok();
        let matches_historical_elf = historical_elf_sha256
            .as_ref()
            .map(|historical_sha256| historical_sha256 == &materialized.sha256);
        patch_program_account(svm, &rent, replacement.program_id, &materialized.elf)?;
        reports.push(ReplacementReport {
            program_id: replacement.program_id.to_string(),
            source: materialized.source,
            elf_path: materialized.path.map(|path| path.display().to_string()),
            elf_sha256: materialized.sha256,
            historical_elf_sha256,
            matches_historical_elf,
        });
    }

    Ok(reports)
}

struct MaterializedReplacement {
    elf: Vec<u8>,
    sha256: String,
    source: String,
    path: Option<PathBuf>,
}

fn materialize_replacement(
    replacement: &ProgramReplacement,
    fixture: &TransactionFixture,
) -> Result<MaterializedReplacement> {
    match &replacement.source {
        ProgramReplacementSource::ElfPath(path) => {
            let elf = read_elf_file(path, "replacement ELF")?;
            let sha256 = hex::encode(Sha256::digest(&elf));
            Ok(MaterializedReplacement {
                elf,
                sha256,
                source: "path".to_string(),
                path: Some(path.clone()),
            })
        }
        ProgramReplacementSource::FixtureCurrent { dump_dir } => {
            let extracted = extract_program_elf(fixture, replacement.program_id)?;
            let path = dump_dir
                .as_ref()
                .map(|dir| dump_current_elf(dir, fixture, replacement.program_id, &extracted))
                .transpose()?;
            Ok(MaterializedReplacement {
                elf: extracted.elf,
                sha256: extracted.sha256,
                source: "fixture-current".to_string(),
                path,
            })
        }
    }
}

fn dump_current_elf(
    dump_dir: &Path,
    fixture: &TransactionFixture,
    program_id: Address,
    extracted: &crate::export::ExtractedProgramElf,
) -> Result<PathBuf> {
    let program_dir = dump_dir.join(program_id.to_string());
    fs::create_dir_all(&program_dir).with_context(|| {
        format!(
            "failed to create current ELF dump directory {}",
            program_dir.display()
        )
    })?;
    let path = program_dir.join(format!("{}.{}.so", fixture.slot, extracted.sha256));
    write_dump_once(&path, &extracted.elf)?;
    Ok(path)
}

fn write_dump_once(path: &Path, bytes: &[u8]) -> Result<()> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            file.write_all(bytes)
                .with_context(|| format!("failed to write {}", path.display()))?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = fs::read(path)
                .with_context(|| format!("failed to read existing {}", path.display()))?;
            if existing != bytes {
                bail!(
                    "refusing to overwrite existing current ELF dump {} with different bytes",
                    path.display()
                );
            }
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("failed to create {}", path.display())),
    }
}

fn patch_program_account(
    svm: &mut LiteSVM,
    rent: &Rent,
    program_id: Address,
    elf: &[u8],
) -> Result<()> {
    let program_account = svm
        .get_account(&program_id)
        .ok_or_else(|| anyhow!("replacement target program {program_id} is absent from fixture"))?;
    let owner = program_account.owner;

    if bpf_loader_upgradeable::check_id(&owner) {
        let UpgradeableLoaderState::Program {
            programdata_address,
        } = bincode::deserialize(&program_account.data)
            .with_context(|| format!("program account {program_id} is not loader-v3 Program"))?
        else {
            bail!("program account {program_id} is not loader-v3 Program");
        };

        let mut programdata_account = svm
            .get_account(&programdata_address)
            .ok_or_else(|| anyhow!("missing ProgramData account {programdata_address}"))?;
        let meta_len = UpgradeableLoaderState::size_of_programdata_metadata();
        let header = programdata_account
            .data
            .get(..meta_len)
            .ok_or_else(|| anyhow!("ProgramData account {programdata_address} is too small"))?;
        let UpgradeableLoaderState::ProgramData {
            slot,
            upgrade_authority_address,
        } = bincode::deserialize(header).with_context(|| {
            format!("failed to decode ProgramData header {programdata_address}")
        })?
        else {
            bail!("ProgramData account {programdata_address} does not contain ProgramData state");
        };

        let mut data = vec![0u8; meta_len];
        bincode::serialize_into(
            &mut data[..meta_len],
            &UpgradeableLoaderState::ProgramData {
                slot,
                upgrade_authority_address,
            },
        )?;
        data.extend_from_slice(elf);
        programdata_account.lamports = programdata_account
            .lamports
            .max(rent.minimum_balance(data.len()));
        programdata_account.data = data;
        svm.set_account_no_checks(
            programdata_address,
            AccountSharedData::from(programdata_account),
        );
        return Ok(());
    }

    if bpf_loader::check_id(&owner) || bpf_loader_deprecated::check_id(&owner) {
        let mut patched = program_account;
        patched.lamports = patched.lamports.max(rent.minimum_balance(elf.len()).max(1));
        patched.data = elf.to_vec();
        svm.set_account_no_checks(program_id, AccountSharedData::from(patched));
        return Ok(());
    }

    if loader_v4::check_id(&owner) {
        let offset = LoaderV4State::program_data_offset();
        let mut patched = program_account;
        let header = patched
            .data
            .get(..offset)
            .ok_or_else(|| anyhow!("loader-v4 account {program_id} is too small"))?
            .to_vec();
        let mut data = header;
        data.extend_from_slice(elf);
        patched.lamports = patched.lamports.max(rent.minimum_balance(data.len()));
        patched.data = data;
        svm.set_account_no_checks(program_id, AccountSharedData::from(patched));
        return Ok(());
    }

    bail!("program {program_id} has unsupported loader owner {owner}");
}

fn expected_status(fixture: &TransactionFixture) -> Result<Result<(), TransactionError>> {
    bincode::deserialize(&fixture.result.status).context("failed to decode expected status")
}

fn return_data_matches(fixture: &TransactionFixture, actual: &TransactionReturnData) -> bool {
    if fixture.result.return_data.is_empty() && actual.data.is_empty() {
        return true;
    }

    actual.program_id == address_from_penrose(&fixture.result.return_data_program)
        && actual.data == fixture.result.return_data
}

fn post_account_mismatches(
    svm: &LiteSVM,
    fixture: &TransactionFixture,
) -> Result<Vec<PostAccountMismatch>> {
    let mut mismatches = Vec::new();
    for expected in &fixture.post_accounts {
        let pubkey = address_from_penrose(&expected.pubkey);
        let expected_data = inline_blob(&expected.data)
            .with_context(|| format!("post account {pubkey} uses unresolved blob data"))?;
        let Some(actual) = svm.get_account(&pubkey) else {
            if expected.lamports == 0 {
                continue;
            }
            mismatches.push(PostAccountMismatch {
                pubkey: pubkey.to_string(),
                field: "presence".to_string(),
                expected: account_summary(expected, expected_data),
                actual: "missing".to_string(),
            });
            continue;
        };

        push_mismatch(
            &mut mismatches,
            pubkey,
            "lamports",
            expected.lamports,
            actual.lamports,
        );
        push_mismatch(
            &mut mismatches,
            pubkey,
            "owner",
            address_from_penrose(&expected.owner),
            actual.owner,
        );
        if !rent_epochs_equivalent(expected, actual.rent_epoch) {
            push_mismatch(
                &mut mismatches,
                pubkey,
                "rent_epoch",
                expected.rent_epoch,
                actual.rent_epoch,
            );
        }
        push_mismatch(
            &mut mismatches,
            pubkey,
            "executable",
            expected.is_executable(),
            actual.executable,
        );
        if actual.data != expected_data {
            mismatches.push(PostAccountMismatch {
                pubkey: pubkey.to_string(),
                field: "data".to_string(),
                expected: data_preview(expected_data),
                actual: data_preview(&actual.data),
            });
        }
    }
    Ok(mismatches)
}

fn rent_epochs_equivalent(expected: &FixtureAccount, actual: u64) -> bool {
    actual == expected.rent_epoch || (actual == 0 && expected.rent_epoch == u64::MAX)
}

fn account_summary(account: &FixtureAccount, data: &[u8]) -> String {
    format!(
        "lamports={} owner={} executable={} rent_epoch={} data={}",
        account.lamports,
        address_from_penrose(&account.owner),
        account.is_executable(),
        account.rent_epoch,
        data_preview(data)
    )
}

fn push_mismatch<T: ToString + PartialEq>(
    mismatches: &mut Vec<PostAccountMismatch>,
    pubkey: Address,
    field: &str,
    expected: T,
    actual: T,
) {
    if expected != actual {
        mismatches.push(PostAccountMismatch {
            pubkey: pubkey.to_string(),
            field: field.to_string(),
            expected: expected.to_string(),
            actual: actual.to_string(),
        });
    }
}

fn fixture_account_to_shared(account: &FixtureAccount) -> Result<AccountSharedData> {
    Ok(AccountSharedData::from(Account {
        lamports: account.lamports,
        data: inline_blob(&account.data)?.to_vec(),
        owner: address_from_penrose(&account.owner),
        executable: account.is_executable(),
        rent_epoch: account.rent_epoch,
    }))
}

fn fixture_sysvar_to_shared(sysvar_account: &FixtureSysvar) -> AccountSharedData {
    AccountSharedData::from(Account {
        lamports: 1,
        data: sysvar_account.data.clone(),
        owner: sysvar::id(),
        executable: false,
        rent_epoch: 0,
    })
}

fn fixture_programdata_to_shared(
    program: &FixtureProgramData,
    rent: &Rent,
) -> Result<AccountSharedData> {
    let data = inline_blob(&program.programdata)?;
    let mut account = AccountSharedData::default();
    account.set_owner(bpf_loader_upgradeable::id());
    account.set_lamports(rent.minimum_balance(data.len()));
    account.set_data_from_slice(data);
    Ok(account)
}

fn extract_rent(sysvars: &[FixtureSysvar]) -> Rent {
    sysvars
        .iter()
        .find(|account| {
            address_from_penrose(&account.sysvar_id) == solana_sdk_ids::sysvar::rent::ID
        })
        .and_then(|account| bincode::deserialize::<Rent>(&account.data).ok())
        .unwrap_or_default()
}

fn feature_set_from_fixture(active_features: &[PubkeyBytes]) -> FeatureSet {
    let mut feature_set = FeatureSet::default();
    for feature in active_features {
        feature_set.activate(&Address::new_from_array(*feature), 0);
    }
    feature_set
}

pub fn address_from_bytes(pubkey: PubkeyBytes) -> Address {
    Address::new_from_array(pubkey)
}

fn address_from_penrose(pubkey: &PubkeyBytes) -> Address {
    address_from_bytes(*pubkey)
}

fn hash_from_bytes(hash: [u8; 32]) -> Hash {
    Hash::new_from_array(hash)
}

fn inline_blob(blob: &FixtureBlob) -> Result<&[u8]> {
    blob.inline_bytes()
        .ok_or_else(|| anyhow!("fixture blob is hash-only; blob resolution is not implemented yet"))
}

fn format_return_data(program_id: &Address, data: &[u8]) -> String {
    format!(
        "program={program_id} len={} sha256={}",
        data.len(),
        hex::encode(Sha256::digest(data))
    )
}

fn data_preview(data: &[u8]) -> String {
    const MAX_BYTES: usize = 96;
    let suffix = if data.len() > MAX_BYTES { "..." } else { "" };
    format!(
        "len={} hex={}{}",
        data.len(),
        hex::encode(&data[..data.len().min(MAX_BYTES)]),
        suffix
    )
}

#[cfg(test)]
mod tests {
    use super::{parse_program_compute_log, program_compute_units_from_logs};

    #[test]
    fn parses_program_compute_log() {
        assert_eq!(
            parse_program_compute_log(
                "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA consumed 123 of 200000 compute units"
            ),
            Some((
                "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".to_string(),
                123
            ))
        );
    }

    #[test]
    fn sums_repeated_program_compute_logs() {
        let reports = program_compute_units_from_logs(&[
            "Program Target1111111111111111111111111111111111 consumed 10 of 200000 compute units"
                .to_string(),
            "Program Other11111111111111111111111111111111111 consumed 99 of 200000 compute units"
                .to_string(),
            "Program Target1111111111111111111111111111111111 consumed 15 of 190000 compute units"
                .to_string(),
        ]);
        let target = reports
            .iter()
            .find(|report| report.program_id == "Target1111111111111111111111111111111111")
            .unwrap();
        assert_eq!(target.consumed, 25);
    }
}
