use {
    crate::{corpus::CaliperLock, spec::CaliperSpec},
    anyhow::{Context, Result},
    serde::Serialize,
    sha2::{Digest, Sha256},
    std::{fs, path::Path},
};

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunMode {
    AdHoc,
    Baseline,
    ProgramBaseline,
    Candidate,
}

impl RunMode {
    fn summary_title(self) -> &'static str {
        match self {
            Self::AdHoc => "ad hoc replay",
            Self::Baseline => "historical fixture replay",
            Self::ProgramBaseline => "explicit program baseline replay",
            Self::Candidate => "candidate replay",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayReport {
    pub mode: RunMode,
    pub signature: String,
    pub slot: u64,
    pub schema_version: u32,
    pub fixture_sha256: String,
    pub replacements: Vec<ReplacementReport>,
    pub status: MatchReport,
    pub compute_units: ComputeUnitReport,
    pub program_compute_units: Vec<ProgramComputeUnitReport>,
    pub return_data: MatchReport,
    pub post_accounts: PostAccountReport,
}

impl ReplayReport {
    pub fn passed(&self) -> bool {
        self.status.matched
            && self.return_data.matched
            && self.compute_units.matched
            && self.post_accounts.matched
    }
}

#[derive(Debug, Serialize)]
pub struct RunReport<'a> {
    pub schema_version: u32,
    pub mode: RunMode,
    pub caliper_name: &'a str,
    pub tool_version: &'a str,
    pub spec_sha256: String,
    pub corpus_sha256: String,
    pub lock_sha256: String,
    pub endpoint: &'a str,
    pub transaction_count: usize,
    pub passed: bool,
    pub historical_reports: Option<&'a [ReplayReport]>,
    pub baseline_reports: Option<&'a [ReplayReport]>,
    pub reports: &'a [ReplayReport],
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplacementReport {
    pub program_id: String,
    pub source: String,
    pub elf_path: Option<String>,
    pub elf_sha256: String,
    pub historical_elf_sha256: Option<String>,
    pub matches_historical_elf: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchReport {
    pub matched: bool,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComputeUnitReport {
    pub scope: String,
    pub matched: bool,
    pub policy: String,
    pub expected: u64,
    pub actual: u64,
    pub delta: i128,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramComputeUnitReport {
    pub program_id: String,
    pub consumed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PostAccountReport {
    pub matched: bool,
    pub checked: usize,
    pub mismatches: Vec<PostAccountMismatch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PostAccountMismatch {
    pub pubkey: String,
    pub field: String,
    pub expected: String,
    pub actual: String,
}

pub fn print_run_summary(reports: &[ReplayReport]) {
    let passed = reports.iter().filter(|report| report.passed()).count();
    let failed = reports.len().saturating_sub(passed);
    let title = reports
        .first()
        .map(|report| report.mode.summary_title())
        .unwrap_or("historical caliper replay");
    let policy = reports
        .first()
        .map(|report| report.compute_units.policy.as_str())
        .unwrap_or("n/a");

    println!("\n--- {title} ---");
    println!("transactions : {}", reports.len());
    println!("passed       : {passed}");
    println!("failed       : {failed}");
    println!("cu policy    : {policy}");

    for report in reports {
        let verdict = if report.passed() { "PASS" } else { "FAIL" };
        println!(
            "{verdict} {} slot={} fixture={} cu_scope={} cu={}=>{} delta={}",
            report.signature,
            report.slot,
            report.fixture_sha256,
            report.compute_units.scope,
            report.compute_units.expected,
            report.compute_units.actual,
            report.compute_units.delta
        );
        if !report.status.matched {
            println!(
                "  status mismatch: expected {} actual {}",
                report.status.expected, report.status.actual
            );
        }
        if !report.return_data.matched {
            println!(
                "  return-data mismatch: expected {} actual {}",
                report.return_data.expected, report.return_data.actual
            );
        }
        if !report.compute_units.matched {
            println!(
                "  compute-unit mismatch: scope {} policy {} expected {} actual {} delta {}",
                report.compute_units.scope,
                report.compute_units.policy,
                report.compute_units.expected,
                report.compute_units.actual,
                report.compute_units.delta
            );
        }
        for mismatch in report.post_accounts.mismatches.iter().take(10) {
            println!(
                "  post-account mismatch {} {} expected={} actual={}",
                mismatch.pubkey, mismatch.field, mismatch.expected, mismatch.actual
            );
        }
        if report.post_accounts.mismatches.len() > 10 {
            println!(
                "  ... {} more post-account mismatches",
                report.post_accounts.mismatches.len() - 10
            );
        }
    }
}

pub fn write_run_report(
    path: &Path,
    spec: &CaliperSpec,
    lock: &CaliperLock,
    mode: RunMode,
    reports: &[ReplayReport],
    historical_reports: Option<&[ReplayReport]>,
    baseline_reports: Option<&[ReplayReport]>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create report directory {}", parent.display()))?;
    }

    let lock_bytes = serde_json::to_vec(lock).context("failed to serialize lock for hashing")?;
    let historical_passed = historical_reports
        .map(|reports| reports.iter().all(ReplayReport::passed))
        .unwrap_or(true);
    let baseline_passed = baseline_reports
        .map(|reports| reports.iter().all(ReplayReport::passed))
        .unwrap_or(true);
    let reports_passed = reports.iter().all(ReplayReport::passed);
    let endpoint = spec.endpoint()?;
    let run_report = RunReport {
        schema_version: 1,
        mode,
        caliper_name: &spec.name,
        tool_version: env!("CARGO_PKG_VERSION"),
        spec_sha256: spec.sha256()?,
        corpus_sha256: spec.corpus_sha256()?,
        lock_sha256: hex::encode(Sha256::digest(&lock_bytes)),
        endpoint: &endpoint.identity,
        transaction_count: reports.len(),
        passed: historical_passed && baseline_passed && reports_passed,
        historical_reports,
        baseline_reports,
        reports,
    };

    let bytes = serde_json::to_vec_pretty(&run_report).context("failed to serialize run report")?;
    fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))
}
