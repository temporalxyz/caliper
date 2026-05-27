use {
    crate::{
        fixture::TransactionFixture,
        oracle::OraclePolicy,
        penrose::{fetch_signatures_for_address, fetch_transaction, FixtureCache, SignatureInfo},
        replay::{self, ReplayInput},
        report::{ReplayReport, RunMode},
        spec::{CaliperSpec, CorpusSource},
    },
    anyhow::{anyhow, Context, Result},
    serde::{Deserialize, Serialize},
    solana_address::Address,
    solana_message::VersionedMessage,
    solana_transaction::versioned::VersionedTransaction,
    std::{
        collections::{BTreeMap, BTreeSet, HashSet},
        fs,
        path::Path,
        time::{SystemTime, UNIX_EPOCH},
    },
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaliperLock {
    pub schema_version: u32,
    pub caliper_name: String,
    pub spec_sha256: String,
    pub corpus_sha256: String,
    pub endpoint: String,
    pub created_unix_seconds: u64,
    pub tool_version: String,
    pub coverage: Option<CorpusCoverage>,
    pub fixtures: Vec<LockedFixture>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedFixture {
    pub signature: String,
    pub label: Option<String>,
    pub discriminator: Option<String>,
    pub discriminators: Vec<String>,
    pub slot: u64,
    pub fixture_schema_version: u32,
    pub fixture_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusCoverage {
    pub source: String,
    pub program_id: String,
    pub rpc_endpoint: String,
    pub per_discriminator: usize,
    pub discriminator_bytes: usize,
    pub scanned_signatures: usize,
    pub inspected_transactions: usize,
    pub fetched_fixtures: usize,
    pub skipped_failed_signatures: usize,
    pub skipped_missing_rpc_transactions: usize,
    pub skipped_non_matching_transactions: usize,
    pub skipped_feature_mismatch: usize,
    pub skipped_unreplayable_fixtures: usize,
    pub exhausted_history: bool,
    pub discriminators: Vec<DiscriminatorCoverage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscriminatorCoverage {
    pub discriminator: String,
    pub label: Option<String>,
    pub requested: usize,
    pub locked: usize,
    pub complete: bool,
}

pub fn build_lock(spec: &CaliperSpec, cache: &FixtureCache) -> Result<CaliperLock> {
    let endpoint = spec.endpoint()?;
    let (fixtures, coverage) = match spec.corpus.source {
        CorpusSource::Explicit => (lock_explicit_fixtures(spec, cache, &endpoint.url)?, None),
        CorpusSource::ProgramTopLevel => lock_program_top_level_fixtures(spec, cache)?,
    };

    Ok(CaliperLock {
        schema_version: 1,
        caliper_name: spec.name.clone(),
        spec_sha256: spec.sha256()?,
        corpus_sha256: spec.corpus_sha256()?,
        endpoint: endpoint.identity,
        created_unix_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system time is before UNIX_EPOCH")?
            .as_secs(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        coverage,
        fixtures,
    })
}

fn lock_explicit_fixtures(
    spec: &CaliperSpec,
    cache: &FixtureCache,
    endpoint: &str,
) -> Result<Vec<LockedFixture>> {
    spec.corpus
        .transactions
        .iter()
        .map(|entry| {
            let cached = cache
                .load_or_fetch(&entry.signature, endpoint)
                .with_context(|| format!("failed to fetch fixture {}", entry.signature))?;
            let fixture = TransactionFixture::deserialize(&cached.bytes)
                .with_context(|| format!("failed to decode fixture {}", entry.signature))?;
            enforce_feature_requirements(spec, &fixture, &entry.signature)?;
            let discriminators = entry.discriminator.iter().cloned().collect::<Vec<String>>();
            Ok(LockedFixture {
                signature: entry.signature.clone(),
                label: entry.label.clone(),
                discriminator: entry.discriminator.clone(),
                discriminators,
                slot: fixture.slot,
                fixture_schema_version: fixture.schema_version,
                fixture_sha256: cached.sha256,
            })
        })
        .collect()
}

fn lock_program_top_level_fixtures(
    spec: &CaliperSpec,
    cache: &FixtureCache,
) -> Result<(Vec<LockedFixture>, Option<CorpusCoverage>)> {
    let program_id = spec
        .corpus
        .program_id
        .as_ref()
        .ok_or_else(|| anyhow!("program-top-level corpus requires corpus.program_id"))?;
    let program_id_address: Address = program_id
        .parse()
        .with_context(|| format!("invalid corpus.program_id {program_id}"))?;
    let endpoint = spec.endpoint()?;
    let rpc_endpoint = spec.corpus_rpc_endpoint()?;
    let per_discriminator = spec.corpus.per_discriminator.unwrap_or(100);
    let discriminator_bytes = spec.corpus.discriminator_bytes.unwrap_or(1);
    let labels = spec
        .corpus
        .expected_discriminators
        .iter()
        .map(|expected| {
            Ok((
                normalize_discriminator(&expected.discriminator, discriminator_bytes)?,
                expected.label.clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;

    let expected = labels.keys().cloned().collect::<BTreeSet<_>>();
    let mut counts = labels
        .keys()
        .map(|discriminator| (discriminator.clone(), 0usize))
        .collect::<BTreeMap<_, _>>();
    let mut fixtures = Vec::new();
    let mut seen = HashSet::new();
    let mut before = spec.corpus.before.clone();
    let mut scanned_signatures = 0usize;
    let mut inspected_transactions = 0usize;
    let mut fetched_fixtures = 0usize;
    let mut skipped_failed_signatures = 0usize;
    let mut skipped_missing_rpc_transactions = 0usize;
    let mut skipped_non_matching_transactions = 0usize;
    let mut skipped_feature_mismatch = 0usize;
    let mut skipped_unreplayable_fixtures = 0usize;
    let mut exhausted_history = false;

    while !quota_complete(&counts, per_discriminator, &expected) {
        let remaining_scan = spec
            .corpus
            .max_signatures
            .map(|max| max.saturating_sub(scanned_signatures));
        if remaining_scan == Some(0) {
            break;
        }
        let page_limit = remaining_scan.unwrap_or(1000).clamp(1, 1000);
        let page = fetch_signatures_for_address(
            &rpc_endpoint.url,
            program_id,
            before.as_deref(),
            spec.corpus.until.as_deref(),
            page_limit,
            cache.signer(),
        )?;
        if page.is_empty() {
            exhausted_history = true;
            break;
        }

        for signature_info in page {
            before = Some(signature_info.signature.clone());
            scanned_signatures += 1;
            if scanned_signatures % 100 == 0 {
                eprintln!(
                    "discovery progress: scanned={} inspected={} locked={}",
                    scanned_signatures,
                    inspected_transactions,
                    fixtures.len()
                );
            }
            if !spec.corpus.include_failed && signature_info.err.is_some() {
                skipped_failed_signatures += 1;
                continue;
            }
            if !seen.insert(signature_info.signature.clone()) {
                continue;
            }

            let context = DiscoveryContext {
                spec,
                cache,
                fixture_endpoint: &endpoint.url,
                rpc_endpoint: &rpc_endpoint.url,
                program_id: program_id_address,
                discriminator_bytes,
                per_discriminator,
                expected: &expected,
            };
            let decision = try_lock_discovered_signature(&context, &signature_info, &mut counts)?;
            match decision {
                DiscoveryDecision::MissingRpcTransaction => {
                    skipped_missing_rpc_transactions += 1;
                    continue;
                }
                DiscoveryDecision::Rejected => {
                    inspected_transactions += 1;
                    skipped_non_matching_transactions += 1;
                    continue;
                }
                DiscoveryDecision::FeatureMismatch => {
                    inspected_transactions += 1;
                    skipped_feature_mismatch += 1;
                    continue;
                }
                DiscoveryDecision::Unreplayable(reason) => {
                    inspected_transactions += 1;
                    skipped_unreplayable_fixtures += 1;
                    eprintln!(
                        "skipped unreplayable fixture {}: {}",
                        signature_info.signature, reason
                    );
                    continue;
                }
                DiscoveryDecision::Locked(locked) => {
                    inspected_transactions += 1;
                    fetched_fixtures += 1;
                    eprintln!(
                        "locked {} discriminator(s) {:?}: {}",
                        locked.discriminators.len(),
                        locked.discriminators,
                        locked.signature
                    );
                    fixtures.push(locked);
                }
            }
            if quota_complete(&counts, per_discriminator, &expected) {
                break;
            }
        }
    }

    let mut all_discriminators = expected;
    all_discriminators.extend(counts.keys().cloned());
    let discriminators = all_discriminators
        .into_iter()
        .map(|discriminator| {
            let locked = counts.get(&discriminator).copied().unwrap_or(0);
            DiscriminatorCoverage {
                label: labels.get(&discriminator).cloned().flatten(),
                discriminator,
                requested: per_discriminator,
                locked,
                complete: locked >= per_discriminator,
            }
        })
        .collect();

    let coverage = CorpusCoverage {
        source: "program-top-level".to_string(),
        program_id: program_id.to_string(),
        rpc_endpoint: rpc_endpoint.identity,
        per_discriminator,
        discriminator_bytes,
        scanned_signatures,
        inspected_transactions,
        fetched_fixtures,
        skipped_failed_signatures,
        skipped_missing_rpc_transactions,
        skipped_non_matching_transactions,
        skipped_feature_mismatch,
        skipped_unreplayable_fixtures,
        exhausted_history,
        discriminators,
    };
    if !spec.corpus.allow_incomplete {
        ensure_complete_coverage(&coverage)?;
    }

    Ok((fixtures, Some(coverage)))
}

enum DiscoveryDecision {
    MissingRpcTransaction,
    Rejected,
    FeatureMismatch,
    Unreplayable(String),
    Locked(LockedFixture),
}

struct DiscoveryContext<'a> {
    spec: &'a CaliperSpec,
    cache: &'a FixtureCache,
    fixture_endpoint: &'a str,
    rpc_endpoint: &'a str,
    program_id: Address,
    discriminator_bytes: usize,
    per_discriminator: usize,
    expected: &'a BTreeSet<String>,
}

fn try_lock_discovered_signature(
    context: &DiscoveryContext<'_>,
    signature_info: &SignatureInfo,
    counts: &mut BTreeMap<String, usize>,
) -> Result<DiscoveryDecision> {
    let Some(rpc_transaction) = fetch_transaction(
        context.rpc_endpoint,
        &signature_info.signature,
        context.cache.signer(),
    )?
    else {
        return Ok(DiscoveryDecision::MissingRpcTransaction);
    };
    if rpc_transaction.slot != signature_info.slot {
        anyhow::bail!(
            "RPC slot mismatch for {}: signatures={} transaction={}",
            signature_info.signature,
            signature_info.slot,
            rpc_transaction.slot
        );
    }
    let discriminators = top_level_discriminators(
        &rpc_transaction.bytes,
        &rpc_transaction.alt_writable,
        &rpc_transaction.alt_readonly,
        context.program_id,
        context.discriminator_bytes,
    )
    .with_context(|| {
        format!(
            "failed to classify top-level instructions for {}",
            signature_info.signature
        )
    })?;
    if discriminators.is_empty() {
        return Ok(DiscoveryDecision::Rejected);
    }

    let mut qualifying = Vec::new();
    for discriminator in discriminators {
        if !context.expected.is_empty() && !context.expected.contains(&discriminator) {
            continue;
        }
        let count = counts.entry(discriminator.clone()).or_default();
        if *count < context.per_discriminator {
            qualifying.push(discriminator);
        }
    }

    if qualifying.is_empty() {
        return Ok(DiscoveryDecision::Rejected);
    }

    qualifying.sort();
    qualifying.dedup();

    let cached = context
        .cache
        .load_or_fetch(&signature_info.signature, context.fixture_endpoint)
        .with_context(|| format!("failed to fetch fixture {}", signature_info.signature))?;
    let fixture = TransactionFixture::deserialize(&cached.bytes)
        .with_context(|| format!("failed to decode fixture {}", signature_info.signature))?;
    if !feature_requirements_met(context.spec, &fixture)? {
        return Ok(DiscoveryDecision::FeatureMismatch);
    }
    if fixture.slot != signature_info.slot {
        anyhow::bail!(
            "fixture slot mismatch for {}: rpc={} fixture={}",
            signature_info.signature,
            signature_info.slot,
            fixture.slot
        );
    }
    if let Some(reason) =
        baseline_replay_failure(&signature_info.signature, &cached.bytes, &cached.sha256)
    {
        return Ok(DiscoveryDecision::Unreplayable(reason));
    }

    for discriminator in &qualifying {
        *counts.entry(discriminator.clone()).or_default() += 1;
    }

    Ok(DiscoveryDecision::Locked(LockedFixture {
        signature: signature_info.signature.clone(),
        label: Some(format!("top-level {}", qualifying.join(","))),
        discriminator: qualifying.first().cloned(),
        discriminators: qualifying,
        slot: fixture.slot,
        fixture_schema_version: fixture.schema_version,
        fixture_sha256: cached.sha256,
    }))
}

fn enforce_feature_requirements(
    spec: &CaliperSpec,
    fixture: &TransactionFixture,
    signature: &str,
) -> Result<()> {
    if feature_requirements_met(spec, fixture)? {
        return Ok(());
    }
    anyhow::bail!("fixture {signature} does not satisfy corpus feature requirements")
}

fn feature_requirements_met(spec: &CaliperSpec, fixture: &TransactionFixture) -> Result<bool> {
    let active_features = fixture
        .enabled_features
        .iter()
        .map(|feature| Address::new_from_array(*feature))
        .collect::<BTreeSet<_>>();
    for feature in &spec.corpus.required_active_features {
        let feature: Address = feature
            .parse()
            .with_context(|| format!("invalid required_active_features entry {feature}"))?;
        if !active_features.contains(&feature) {
            return Ok(false);
        }
    }
    for feature in &spec.corpus.required_inactive_features {
        let feature: Address = feature
            .parse()
            .with_context(|| format!("invalid required_inactive_features entry {feature}"))?;
        if active_features.contains(&feature) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn baseline_replay_failure(
    signature: &str,
    fixture_bytes: &[u8],
    fixture_sha256: &str,
) -> Option<String> {
    let oracle = OraclePolicy::default();
    match replay::replay_fixture(ReplayInput {
        signature,
        fixture_bytes,
        fixture_sha256,
        replacements: &[],
        mode: RunMode::Baseline,
        oracle: &oracle,
    }) {
        Ok(report) if report.passed() => None,
        Ok(report) => Some(replay_failure_reason(&report)),
        Err(err) => Some(format!("replay error: {err:#}")),
    }
}

fn replay_failure_reason(report: &ReplayReport) -> String {
    let mut reasons = Vec::new();
    if !report.status.matched {
        reasons.push("status".to_string());
    }
    if !report.return_data.matched {
        reasons.push("return-data".to_string());
    }
    if !report.compute_units.matched {
        reasons.push(format!(
            "compute-units expected={} actual={}",
            report.compute_units.expected, report.compute_units.actual
        ));
    }
    if !report.post_accounts.matched {
        reasons.push(format!(
            "post-accounts mismatches={}",
            report.post_accounts.mismatches.len()
        ));
    }
    reasons.join(", ")
}

pub fn save_lock(lock: &CaliperLock, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create lock directory {}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(lock).context("failed to serialize caliper lock")?;
    fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))
}

pub fn load_lock(path: &Path) -> Result<CaliperLock> {
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read caliper lock {}", path.display()))?;
    let lock: CaliperLock = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    if lock.schema_version != 1 {
        anyhow::bail!("unsupported lock schema_version {}", lock.schema_version);
    }
    Ok(lock)
}

pub fn print_lock_summary(lock: &CaliperLock) {
    let Some(coverage) = &lock.coverage else {
        return;
    };
    println!("coverage source : {}", coverage.source);
    println!("program         : {}", coverage.program_id);
    println!("rpc endpoint    : {}", coverage.rpc_endpoint);
    println!("scanned         : {}", coverage.scanned_signatures);
    println!("inspected       : {}", coverage.inspected_transactions);
    println!("fixtures        : {}", coverage.fetched_fixtures);
    println!(
        "skipped         : failed={} missing-rpc={} non-matching={} feature-mismatch={} unreplayable={}",
        coverage.skipped_failed_signatures,
        coverage.skipped_missing_rpc_transactions,
        coverage.skipped_non_matching_transactions,
        coverage.skipped_feature_mismatch,
        coverage.skipped_unreplayable_fixtures
    );
    println!("discriminators:");
    for discriminator in &coverage.discriminators {
        let label = discriminator.label.as_deref().unwrap_or("unknown");
        let status = if discriminator.complete {
            "complete"
        } else {
            "missing"
        };
        println!(
            "  {} {:<28} {}/{} {}",
            discriminator.discriminator,
            label,
            discriminator.locked,
            discriminator.requested,
            status
        );
    }
}

fn ensure_complete_coverage(coverage: &CorpusCoverage) -> Result<()> {
    let incomplete = coverage
        .discriminators
        .iter()
        .filter(|discriminator| !discriminator.complete)
        .map(|discriminator| {
            let label = discriminator.label.as_deref().unwrap_or("unknown");
            format!(
                "{} {} {}/{}",
                discriminator.discriminator, label, discriminator.locked, discriminator.requested
            )
        })
        .collect::<Vec<_>>();
    if !incomplete.is_empty() {
        anyhow::bail!(
            "corpus coverage incomplete for {}. Widen before/until/max_signatures or set corpus.allow_incomplete = true for a smoke corpus.",
            incomplete.join(", ")
        );
    }
    Ok(())
}

fn top_level_discriminators(
    transaction_bytes: &[u8],
    alt_writable: &[Address],
    alt_readonly: &[Address],
    program_id: Address,
    discriminator_bytes: usize,
) -> Result<Vec<String>> {
    let tx: VersionedTransaction =
        bincode::deserialize(transaction_bytes).context("failed to decode RPC transaction")?;
    let mut discriminators = BTreeSet::new();
    match &tx.message {
        VersionedMessage::Legacy(message) => {
            for instruction in &message.instructions {
                let Some(ix_program_id) = message
                    .account_keys
                    .get(usize::from(instruction.program_id_index))
                else {
                    continue;
                };
                if *ix_program_id == program_id {
                    discriminators.insert(discriminator_from_data(
                        &instruction.data,
                        discriminator_bytes,
                    ));
                }
            }
        }
        VersionedMessage::V0(message) => {
            let mut account_keys = message.account_keys.clone();
            account_keys.extend(alt_writable.iter().copied());
            account_keys.extend(alt_readonly.iter().copied());
            for instruction in &message.instructions {
                let Some(ix_program_id) =
                    account_keys.get(usize::from(instruction.program_id_index))
                else {
                    continue;
                };
                if *ix_program_id == program_id {
                    discriminators.insert(discriminator_from_data(
                        &instruction.data,
                        discriminator_bytes,
                    ));
                }
            }
        }
    }
    Ok(discriminators.into_iter().collect())
}

fn discriminator_from_data(data: &[u8], discriminator_bytes: usize) -> String {
    if data.is_empty() {
        return "empty".to_string();
    }
    let width = data.len().min(discriminator_bytes);
    format!("0x{}", hex::encode(&data[..width]))
}

fn normalize_discriminator(raw: &str, discriminator_bytes: usize) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed == "empty" {
        return Ok(trimmed.to_string());
    }
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let expected_len = discriminator_bytes * 2;
    if hex.len() != expected_len {
        anyhow::bail!(
            "discriminator {raw} must be {expected_len} hex chars for {discriminator_bytes} byte(s)"
        );
    }
    let _ = hex::decode(hex).with_context(|| format!("invalid discriminator hex {raw}"))?;
    Ok(format!("0x{}", hex.to_ascii_lowercase()))
}

fn quota_complete(
    counts: &BTreeMap<String, usize>,
    per_discriminator: usize,
    expected: &BTreeSet<String>,
) -> bool {
    if expected.is_empty() {
        return false;
    }
    expected
        .iter()
        .all(|discriminator| counts.get(discriminator).copied().unwrap_or(0) >= per_discriminator)
}
