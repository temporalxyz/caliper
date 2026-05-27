mod artifact;
mod cli;
mod corpus;
mod endpoint;
mod export;
mod fixture;
mod inspect;
mod oracle;
mod penrose;
mod replay;
mod report;
mod spec;
mod x402;

use {
    anyhow::{Context, Result},
    clap::Parser,
    cli::{CheckArgs, Cli, Commands, ReplayArgs, TopupArgs},
    corpus::{build_lock, load_lock, print_lock_summary, save_lock},
    endpoint::resolve_endpoint,
    export::export_program_elf,
    inspect::{inspect_fixture, print_inspection_summary},
    oracle::OraclePolicy,
    penrose::FixtureCache,
    rayon::prelude::*,
    replay::{ProgramReplacement, ReplayInput},
    report::{write_run_report, RunMode},
    spec::CaliperSpec,
    std::{
        collections::BTreeMap,
        fs::{self, OpenOptions},
        io::Write,
        path::Path,
        sync::Mutex,
    },
    x402::RequestSigner,
};

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Check(args) => check_caliper(args)?,
        Commands::Replay(args) => replay_signatures(args)?,
        Commands::ExportProgram(args) => {
            let endpoint = resolve_endpoint(
                args.endpoint.as_deref(),
                args.endpoint_env.as_deref(),
                "--endpoint",
            )?;
            let cache = fixture_cache(args.cache_dir)?;
            let cached = cache
                .load_or_fetch(&args.signature, &endpoint.url)
                .with_context(|| format!("failed to load fixture for {}", args.signature))?;
            let exported = export_program_elf(&cached.bytes, &args.program_id, &args.output)
                .with_context(|| {
                    format!(
                        "failed to export program {} from {}",
                        args.program_id, args.signature
                    )
                })?;
            println!(
                "exported {} bytes for {} to {} sha256={}",
                exported.bytes,
                exported.program_id,
                args.output.display(),
                exported.sha256
            );
        }
        Commands::Inspect(args) => {
            let lock = load_lock(&args.lock)?;
            let cache = fixture_cache(args.cache_dir)?;
            let inspections = lock
                .fixtures
                .iter()
                .map(|entry| {
                    let cached = cache.load_by_signature(&entry.signature).with_context(|| {
                        format!("fixture {} is missing from cache", entry.signature)
                    })?;
                    if cached.sha256 != entry.fixture_sha256 {
                        anyhow::bail!(
                            "fixture hash mismatch for {}: lock={} cache={}",
                            entry.signature,
                            entry.fixture_sha256,
                            cached.sha256
                        );
                    }
                    inspect_fixture(&entry.signature, &cached.bytes, &cached.sha256)
                })
                .collect::<Result<Vec<_>>>()?;
            if let Some(json) = args.json {
                if let Some(parent) = json.parent() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("failed to create inspect directory {}", parent.display())
                    })?;
                }
                fs::write(&json, serde_json::to_vec_pretty(&inspections)?)
                    .with_context(|| format!("failed to write {}", json.display()))?;
            }
            print_inspection_summary(&inspections);
        }
        Commands::Lock(args) => {
            configure_jobs(args.jobs)?;
            let spec = CaliperSpec::load(&args.spec)?;
            let cache = fixture_cache(spec.cache_dir_path())?;
            let lock = build_lock(&spec, &cache)?;
            save_lock(&lock, &args.output)?;
            println!(
                "locked {} fixture(s) into {}",
                lock.fixtures.len(),
                args.output.display()
            );
            print_lock_summary(&lock);
        }
        Commands::Run(args) => {
            let spec = CaliperSpec::load(&args.spec)?;
            spec.validate_program_artifacts()?;
            configure_jobs(args.jobs.or(spec.jobs))?;
            let lock = load_lock(&args.lock)?;
            validate_lock_for_spec(&spec, &lock, false)?;
            let cache = fixture_cache(spec.cache_dir_path())?;
            let oracle = spec.oracle_policy();
            let historical_oracle = OraclePolicy::default();

            let baseline =
                replay_locked(&lock, &cache, &[], RunMode::Baseline, &historical_oracle)?;
            report::print_run_summary(&baseline);
            if baseline.iter().any(|report| !report.passed()) {
                write_run_report(
                    &args.output,
                    &spec,
                    &lock,
                    RunMode::Baseline,
                    &baseline,
                    None,
                    None,
                )?;
                anyhow::bail!("baseline replay failed; refusing candidate replay");
            }

            let baseline_replacements = spec.baseline_replacements()?;
            let replacements = spec.replacements()?;
            if replacements.is_empty() {
                write_run_report(
                    &args.output,
                    &spec,
                    &lock,
                    RunMode::Baseline,
                    &baseline,
                    None,
                    None,
                )?;
                return Ok(());
            }

            if !baseline_replacements.is_empty() {
                let state_oracle = OraclePolicy::state_only();
                let program_baseline = replay_locked(
                    &lock,
                    &cache,
                    &baseline_replacements,
                    RunMode::ProgramBaseline,
                    &state_oracle,
                )?;
                report::print_run_summary(&program_baseline);
                if program_baseline.iter().any(|report| !report.passed()) {
                    write_run_report(
                        &args.output,
                        &spec,
                        &lock,
                        RunMode::ProgramBaseline,
                        &program_baseline,
                        Some(&baseline),
                        None,
                    )?;
                    anyhow::bail!(
                        "explicit program baseline replay failed; refusing candidate replay"
                    );
                }

                let mut candidate = replay_locked(
                    &lock,
                    &cache,
                    &replacements,
                    RunMode::Candidate,
                    &state_oracle,
                )?;
                compare_candidate_compute_to_program_baseline(
                    &mut candidate,
                    &program_baseline,
                    &oracle,
                    &baseline_replacements[0].program_id.to_string(),
                )?;
                report::print_run_summary(&candidate);
                write_run_report(
                    &args.output,
                    &spec,
                    &lock,
                    RunMode::Candidate,
                    &candidate,
                    Some(&baseline),
                    Some(&program_baseline),
                )?;

                if candidate.iter().any(|report| !report.passed()) {
                    std::process::exit(1);
                }
                return Ok(());
            }

            let candidate =
                replay_locked(&lock, &cache, &replacements, RunMode::Candidate, &oracle)?;
            report::print_run_summary(&candidate);
            write_run_report(
                &args.output,
                &spec,
                &lock,
                RunMode::Candidate,
                &candidate,
                Some(&baseline),
                None,
            )?;

            if candidate.iter().any(|report| !report.passed()) {
                std::process::exit(1);
            }
        }
        Commands::Topup(args) => topup_credits(args)?,
    }

    Ok(())
}

fn topup_credits(args: TopupArgs) -> Result<()> {
    let endpoint = resolve_endpoint(
        args.endpoint.as_deref(),
        args.endpoint_env.as_deref(),
        "--endpoint",
    )?;
    x402::topup(&endpoint.url)
}

/// Build a fixture cache with the x402 payer (if any) resolved from the
/// environment. When `CALIPER_X402_KEYPAIR` is unset, no headers are signed.
fn fixture_cache(root: std::path::PathBuf) -> Result<FixtureCache> {
    Ok(FixtureCache::new(root).with_signer(RequestSigner::from_env()?))
}

fn check_caliper(args: CheckArgs) -> Result<()> {
    let spec = CaliperSpec::load(&args.spec)?;
    println!("spec       : OK {}", args.spec.display());
    println!("name       : {}", spec.name);
    println!("mode       : {}", spec.program_mode());
    println!("endpoint   : {}", spec.endpoint()?.display());
    println!("corpus hash: {}", spec.corpus_sha256()?);

    spec.validate_program_artifacts()?;
    if let Some(program) = &spec.program {
        if program.current {
            println!("artifacts  : fixture-current");
        } else {
            println!("artifacts  : OK");
        }
    }

    let Some(lock_path) = args.lock else {
        println!("lock       : not checked");
        return Ok(());
    };

    let lock = load_lock(&lock_path)?;
    validate_lock_for_spec(&spec, &lock, args.require_complete_coverage)?;
    let cache = fixture_cache(spec.cache_dir_path())?;
    validate_cached_fixtures(&lock, &cache)?;

    println!("lock       : OK {}", lock_path.display());
    println!("fixtures   : {}", lock.fixtures.len());
    print_lock_summary(&lock);

    Ok(())
}

fn validate_lock_for_spec(
    spec: &CaliperSpec,
    lock: &corpus::CaliperLock,
    require_complete_coverage: bool,
) -> Result<()> {
    let expected_corpus_hash = spec.corpus_sha256()?;
    if lock.corpus_sha256 != expected_corpus_hash {
        anyhow::bail!(
            "lock corpus hash mismatch: lock={} spec={}. Re-run `caliper lock` for this corpus.",
            lock.corpus_sha256,
            expected_corpus_hash
        );
    }
    if lock.fixtures.is_empty() {
        anyhow::bail!("lock contains no fixtures");
    }

    let enforce_complete = require_complete_coverage || !spec.corpus.allow_incomplete;
    if enforce_complete {
        let incomplete = incomplete_discriminators(lock);
        if !incomplete.is_empty() {
            anyhow::bail!(
                "lock coverage is incomplete for {}. Widen before/until/max_signatures or set corpus.allow_incomplete = true for a smoke corpus.",
                incomplete.join(", ")
            );
        }
    }

    Ok(())
}

fn validate_cached_fixtures(lock: &corpus::CaliperLock, cache: &FixtureCache) -> Result<()> {
    for entry in &lock.fixtures {
        let cached = cache
            .load_by_signature(&entry.signature)
            .with_context(|| format!("fixture {} is missing from cache", entry.signature))?;
        if cached.sha256 != entry.fixture_sha256 {
            anyhow::bail!(
                "fixture hash mismatch for {}: lock={} cache={}",
                entry.signature,
                entry.fixture_sha256,
                cached.sha256
            );
        }
    }
    Ok(())
}

fn incomplete_discriminators(lock: &corpus::CaliperLock) -> Vec<String> {
    lock.coverage
        .as_ref()
        .map(|coverage| {
            coverage
                .discriminators
                .iter()
                .filter(|discriminator| !discriminator.complete)
                .map(|discriminator| {
                    let label = discriminator.label.as_deref().unwrap_or("unknown");
                    format!(
                        "{} {} {}/{}",
                        discriminator.discriminator,
                        label,
                        discriminator.locked,
                        discriminator.requested
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn compare_candidate_compute_to_program_baseline(
    candidate: &mut [report::ReplayReport],
    program_baseline: &[report::ReplayReport],
    oracle: &OraclePolicy,
    program_id: &str,
) -> Result<()> {
    let baseline_by_signature = program_baseline
        .iter()
        .map(|report| {
            Ok((
                report.signature.as_str(),
                program_compute_units(report, program_id).with_context(|| {
                    format!(
                        "explicit program baseline did not execute target program {program_id} for {}",
                        report.signature
                    )
                })?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;

    for report in candidate {
        let baseline_compute_units = baseline_by_signature
            .get(report.signature.as_str())
            .copied()
            .with_context(|| {
                format!(
                    "missing explicit program baseline report for {}",
                    report.signature
                )
            })?;
        let actual = program_compute_units(report, program_id);
        let (matched, policy, actual) = match actual {
            Some(actual) => {
                let (matched, policy) = oracle
                    .compute_units
                    .evaluate(baseline_compute_units, actual);
                (
                    matched,
                    format!("program-baseline:program-cu:{policy}"),
                    actual,
                )
            }
            None => (
                false,
                format!("program-baseline:missing-program-cu:{program_id}"),
                0,
            ),
        };
        report.compute_units.matched = matched;
        report.compute_units.scope = format!("program:{program_id}");
        report.compute_units.policy = policy;
        report.compute_units.expected = baseline_compute_units;
        report.compute_units.actual = actual;
        report.compute_units.delta = i128::from(actual) - i128::from(baseline_compute_units);
    }

    Ok(())
}

fn program_compute_units(report: &report::ReplayReport, program_id: &str) -> Option<u64> {
    report
        .program_compute_units
        .iter()
        .find(|entry| entry.program_id == program_id)
        .map(|entry| entry.consumed)
}

fn replay_signatures(args: ReplayArgs) -> Result<()> {
    configure_jobs(args.jobs)?;
    let endpoint = resolve_endpoint(
        args.endpoint.as_deref(),
        args.endpoint_env.as_deref(),
        "--endpoint",
    )?;
    let replacements = args
        .replace_program
        .iter()
        .map(|spec| ProgramReplacement::parse(spec))
        .collect::<Result<Vec<_>>>()?;

    let cache = fixture_cache(args.cache_dir)?;
    let oracle = OraclePolicy::default();
    let jsonl = args
        .jsonl
        .map(|path| open_jsonl(&path))
        .transpose()?
        .map(Mutex::new);

    let reports = args
        .signatures
        .par_iter()
        .map(|signature| {
            let cached = cache
                .load_or_fetch(signature, &endpoint.url)
                .with_context(|| format!("failed to load fixture for {signature}"))?;
            let report = replay::replay_fixture(ReplayInput {
                signature,
                fixture_bytes: &cached.bytes,
                fixture_sha256: &cached.sha256,
                replacements: &replacements,
                mode: RunMode::AdHoc,
                oracle: &oracle,
            })?;

            if let Some(jsonl) = &jsonl {
                let mut file = jsonl
                    .lock()
                    .map_err(|_| anyhow::anyhow!("jsonl writer lock poisoned"))?;
                serde_json::to_writer(&mut *file, &report)?;
                file.write_all(b"\n")?;
            }

            Ok(report)
        })
        .collect::<Result<Vec<_>>>()?;

    report::print_run_summary(&reports);

    if reports.iter().any(|report| !report.passed()) {
        std::process::exit(1);
    }
    Ok(())
}

fn replay_locked(
    lock: &corpus::CaliperLock,
    cache: &FixtureCache,
    replacements: &[ProgramReplacement],
    mode: RunMode,
    oracle: &OraclePolicy,
) -> Result<Vec<report::ReplayReport>> {
    lock.fixtures
        .par_iter()
        .map(|entry| {
            let cached = cache
                .load_by_signature(&entry.signature)
                .with_context(|| format!("fixture {} is missing from cache", entry.signature))?;
            if cached.sha256 != entry.fixture_sha256 {
                anyhow::bail!(
                    "fixture hash mismatch for {}: lock={} cache={}",
                    entry.signature,
                    entry.fixture_sha256,
                    cached.sha256
                );
            }
            replay::replay_fixture(ReplayInput {
                signature: &entry.signature,
                fixture_bytes: &cached.bytes,
                fixture_sha256: &cached.sha256,
                replacements,
                mode,
                oracle,
            })
        })
        .collect()
}

fn configure_jobs(jobs: Option<usize>) -> Result<()> {
    if let Some(jobs) = jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build_global()
            .context("failed to configure rayon worker pool")?;
    }
    Ok(())
}

fn open_jsonl(path: &Path) -> Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create jsonl directory {}", parent.display()))?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open jsonl output {}", path.display()))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            oracle::ComputeUnitPolicy,
            report::{
                ComputeUnitReport, MatchReport, PostAccountReport, ProgramComputeUnitReport,
                ReplayReport,
            },
        },
    };

    const TARGET_PROGRAM: &str = "Target1111111111111111111111111111111111";

    #[test]
    fn explicit_program_baseline_fails_when_candidate_program_cu_log_is_missing() {
        let baseline = vec![report_with_program_units(
            "sig",
            RunMode::ProgramBaseline,
            Some(100),
        )];
        let mut candidate = vec![report_with_program_units("sig", RunMode::Candidate, None)];
        let oracle = OraclePolicy {
            compute_units: ComputeUnitPolicy::MaxRatio {
                numerator: 1,
                denominator: 10,
            },
        };

        compare_candidate_compute_to_program_baseline(
            &mut candidate,
            &baseline,
            &oracle,
            TARGET_PROGRAM,
        )
        .unwrap();

        assert!(!candidate[0].compute_units.matched);
        assert_eq!(candidate[0].compute_units.actual, 0);
        assert!(candidate[0]
            .compute_units
            .policy
            .contains("missing-program-cu"));
    }

    #[test]
    fn explicit_program_baseline_uses_target_program_units() {
        let baseline = vec![report_with_program_units(
            "sig",
            RunMode::ProgramBaseline,
            Some(100),
        )];
        let mut candidate = vec![report_with_program_units(
            "sig",
            RunMode::Candidate,
            Some(10),
        )];
        let oracle = OraclePolicy {
            compute_units: ComputeUnitPolicy::MaxRatio {
                numerator: 1,
                denominator: 10,
            },
        };

        compare_candidate_compute_to_program_baseline(
            &mut candidate,
            &baseline,
            &oracle,
            TARGET_PROGRAM,
        )
        .unwrap();

        assert!(candidate[0].compute_units.matched);
        assert_eq!(
            candidate[0].compute_units.scope,
            format!("program:{TARGET_PROGRAM}")
        );
        assert_eq!(candidate[0].compute_units.expected, 100);
        assert_eq!(candidate[0].compute_units.actual, 10);
    }

    fn report_with_program_units(
        signature: &str,
        mode: RunMode,
        units: Option<u64>,
    ) -> ReplayReport {
        ReplayReport {
            mode,
            signature: signature.to_string(),
            slot: 1,
            schema_version: 1,
            fixture_sha256: "fixture".to_string(),
            replacements: Vec::new(),
            status: matched_report(),
            compute_units: ComputeUnitReport {
                scope: "transaction".to_string(),
                matched: true,
                policy: "record-only".to_string(),
                expected: 0,
                actual: 0,
                delta: 0,
            },
            program_compute_units: units
                .map(|consumed| {
                    vec![ProgramComputeUnitReport {
                        program_id: TARGET_PROGRAM.to_string(),
                        consumed,
                    }]
                })
                .unwrap_or_default(),
            return_data: matched_report(),
            post_accounts: PostAccountReport {
                matched: true,
                checked: 0,
                mismatches: Vec::new(),
            },
        }
    }

    fn matched_report() -> MatchReport {
        MatchReport {
            matched: true,
            expected: "ok".to_string(),
            actual: "ok".to_string(),
        }
    }
}
