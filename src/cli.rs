use {
    clap::{Args, Parser, Subcommand},
    std::path::PathBuf,
};

#[derive(Debug, Parser)]
#[command(
    name = "caliper",
    about = "Replay locked historical Solana fixtures against candidate programs",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    #[command(
        about = "Validate a caliper spec, optional lockfile, fixture cache, and program artifacts"
    )]
    Check(CheckArgs),
    #[command(about = "Export a program ELF embedded in a historical fixture")]
    ExportProgram(ExportProgramArgs),
    #[command(about = "Inspect a locked corpus and embedded fixture contents")]
    Inspect(InspectArgs),
    #[command(about = "Resolve a caliper spec into a hash-locked fixture corpus")]
    Lock(LockArgs),
    #[command(about = "Replay one or more signatures without a caliper spec")]
    Replay(ReplayArgs),
    #[command(about = "Run the full historical caliper gate from a spec and lockfile")]
    Run(RunArgs),
    #[command(
        about = "Refill x402 credits for the gated Delorean/Penrose endpoint via a USDC payment"
    )]
    Topup(TopupArgs),
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    #[arg(default_value = "caliper.toml", help = "Caliper spec to validate")]
    pub spec: PathBuf,

    #[arg(
        long,
        help = "Optional lockfile to validate against the spec and cache"
    )]
    pub lock: Option<PathBuf>,

    #[arg(
        long,
        help = "Fail if any expected discriminator bucket is incomplete, even when the spec allows incomplete corpora"
    )]
    pub require_complete_coverage: bool,
}

#[derive(Debug, Args)]
pub struct ExportProgramArgs {
    #[arg(help = "Transaction signature whose Penrose fixture contains the program")]
    pub signature: String,

    #[arg(help = "Program id to extract from the fixture")]
    pub program_id: String,

    #[arg(long, help = "Output path for the extracted ELF")]
    pub output: PathBuf,

    #[arg(long, help = "Penrose/Delorean RPC endpoint URL")]
    pub endpoint: Option<String>,

    #[arg(
        long,
        help = "Environment variable containing the Penrose/Delorean RPC endpoint URL"
    )]
    pub endpoint_env: Option<String>,

    #[arg(
        long,
        default_value = ".caliper/fixtures",
        help = "Fixture cache directory"
    )]
    pub cache_dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    #[arg(default_value = "caliper.lock.json", help = "Lockfile to inspect")]
    pub lock: PathBuf,

    #[arg(
        long,
        default_value = ".caliper/fixtures",
        help = "Fixture cache directory"
    )]
    pub cache_dir: PathBuf,

    #[arg(long, help = "Optional JSON inspection output path")]
    pub json: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct LockArgs {
    #[arg(default_value = "caliper.toml", help = "Caliper spec to lock")]
    pub spec: PathBuf,

    #[arg(
        long,
        default_value = "caliper.lock.json",
        help = "Lockfile output path"
    )]
    pub output: PathBuf,

    #[arg(long, help = "Parallel worker count")]
    pub jobs: Option<usize>,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    #[arg(required = true, help = "Transaction signatures to replay")]
    pub signatures: Vec<String>,

    #[arg(long, help = "Penrose/Delorean RPC endpoint URL")]
    pub endpoint: Option<String>,

    #[arg(
        long,
        help = "Environment variable containing the Penrose/Delorean RPC endpoint URL"
    )]
    pub endpoint_env: Option<String>,

    #[arg(
        long,
        default_value = ".caliper/fixtures",
        help = "Fixture cache directory"
    )]
    pub cache_dir: PathBuf,

    #[arg(
        long = "replace-program",
        value_name = "PROGRAM_ID:ELF_PATH",
        help = "Patch a fixture program with a candidate ELF"
    )]
    pub replace_program: Vec<String>,

    #[arg(long, help = "Parallel worker count")]
    pub jobs: Option<usize>,

    #[arg(long, help = "Append replay reports as JSON Lines")]
    pub jsonl: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(default_value = "caliper.toml", help = "Caliper spec to run")]
    pub spec: PathBuf,

    #[arg(
        long,
        default_value = "caliper.lock.json",
        help = "Lockfile produced by `caliper lock`"
    )]
    pub lock: PathBuf,

    #[arg(
        long,
        default_value = ".caliper/runs/latest.json",
        help = "Run report JSON output path"
    )]
    pub output: PathBuf,

    #[arg(long, help = "Parallel worker count")]
    pub jobs: Option<usize>,
}

#[derive(Debug, Args)]
pub struct TopupArgs {
    #[arg(long, help = "Gated Delorean/Penrose endpoint URL to top up")]
    pub endpoint: Option<String>,

    #[arg(
        long,
        help = "Environment variable containing the gated Delorean/Penrose endpoint URL"
    )]
    pub endpoint_env: Option<String>,
}
