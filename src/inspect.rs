use {
    crate::{
        fixture::{PubkeyBytes, TransactionFixture},
        replay::address_from_bytes,
    },
    anyhow::{Context, Result},
    serde::Serialize,
    solana_address::Address,
    solana_message::VersionedMessage,
    solana_transaction::versioned::VersionedTransaction,
    std::collections::{BTreeMap, BTreeSet},
};

#[derive(Debug, Clone, Serialize)]
pub struct FixtureInspection {
    pub signature: String,
    pub slot: u64,
    pub schema_version: u32,
    pub fixture_sha256: String,
    pub transaction_version: String,
    pub enabled_features: usize,
    pub pre_accounts: usize,
    pub post_accounts: usize,
    pub loader_v3_programs: Vec<String>,
    pub alt_writable: usize,
    pub alt_readonly: usize,
    pub expected_compute_units: u64,
    pub top_level_programs: Vec<String>,
}

pub fn inspect_fixture(
    signature: &str,
    fixture_bytes: &[u8],
    fixture_sha256: &str,
) -> Result<FixtureInspection> {
    let fixture = TransactionFixture::deserialize(fixture_bytes)
        .with_context(|| format!("failed to decode fixture {signature}"))?;
    let versioned_tx: VersionedTransaction = bincode::deserialize(&fixture.transaction)
        .with_context(|| format!("failed to decode transaction {signature}"))?;

    let (transaction_version, top_level_programs) =
        inspect_transaction_programs(&versioned_tx, &fixture);
    let loader_v3_programs = fixture
        .programs
        .iter()
        .map(|program| address_from_bytes(program.program_id).to_string())
        .collect();

    Ok(FixtureInspection {
        signature: signature.to_string(),
        slot: fixture.slot,
        schema_version: fixture.schema_version,
        fixture_sha256: fixture_sha256.to_string(),
        transaction_version,
        enabled_features: fixture.enabled_features.len(),
        pre_accounts: fixture.pre_accounts.len(),
        post_accounts: fixture.post_accounts.len(),
        loader_v3_programs,
        alt_writable: fixture.alt_writable.len(),
        alt_readonly: fixture.alt_readonly.len(),
        expected_compute_units: fixture.result.compute_units_consumed,
        top_level_programs,
    })
}

pub fn print_inspection_summary(inspections: &[FixtureInspection]) {
    println!("\n--- historical caliper corpus inspection ---");
    println!("transactions : {}", inspections.len());

    let mut programs = BTreeMap::<String, usize>::new();
    let mut loader_programs = BTreeSet::<String>::new();
    for inspection in inspections {
        for program in &inspection.top_level_programs {
            *programs.entry(program.clone()).or_default() += 1;
        }
        for program in &inspection.loader_v3_programs {
            loader_programs.insert(program.clone());
        }
    }

    println!("top-level programs:");
    for (program, count) in programs {
        println!("  {program}: {count}");
    }

    println!("embedded loader-v3 programs:");
    for program in loader_programs {
        println!("  {program}");
    }

    for inspection in inspections {
        println!(
            "tx {} slot={} version={} pre={} post={} alts={}/{} cu={}",
            inspection.signature,
            inspection.slot,
            inspection.transaction_version,
            inspection.pre_accounts,
            inspection.post_accounts,
            inspection.alt_writable,
            inspection.alt_readonly,
            inspection.expected_compute_units
        );
    }
}

fn inspect_transaction_programs(
    tx: &VersionedTransaction,
    fixture: &TransactionFixture,
) -> (String, Vec<String>) {
    match &tx.message {
        VersionedMessage::Legacy(message) => {
            let programs = message
                .instructions
                .iter()
                .filter_map(|instruction| {
                    message
                        .account_keys
                        .get(usize::from(instruction.program_id_index))
                        .map(ToString::to_string)
                })
                .collect();
            ("legacy".to_string(), programs)
        }
        VersionedMessage::V0(message) => {
            let mut account_keys = message.account_keys.clone();
            account_keys.extend(fixture.alt_writable.iter().map(address_from_pubkey_ref));
            account_keys.extend(fixture.alt_readonly.iter().map(address_from_pubkey_ref));
            let programs = message
                .instructions
                .iter()
                .filter_map(|instruction| {
                    account_keys
                        .get(usize::from(instruction.program_id_index))
                        .map(ToString::to_string)
                })
                .collect();
            ("v0".to_string(), programs)
        }
    }
}

fn address_from_pubkey_ref(pubkey: &PubkeyBytes) -> Address {
    address_from_bytes(*pubkey)
}
