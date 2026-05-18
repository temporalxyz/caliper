use {
    crate::{
        artifact::validate_elf_file,
        endpoint::{resolve_endpoint, ResolvedEndpoint},
        oracle::OraclePolicy,
        replay::ProgramReplacement,
    },
    anyhow::{Context, Result},
    serde::{Deserialize, Serialize},
    sha2::{Digest, Sha256},
    std::{
        fs,
        path::{Path, PathBuf},
    },
};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CaliperSpec {
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_env: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub jobs: Option<usize>,
    pub program: Option<ProgramSpec>,
    pub corpus: CorpusSpec,
    pub oracle: Option<OracleSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProgramSpec {
    pub id: String,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub baseline_elf: Option<PathBuf>,
    #[serde(default)]
    pub candidate_elf: Option<PathBuf>,
    #[serde(default)]
    pub dump_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CorpusSpec {
    pub source: CorpusSource,
    #[serde(default)]
    pub transactions: Vec<CorpusTransaction>,
    #[serde(default)]
    pub program_id: Option<String>,
    #[serde(default)]
    pub rpc_endpoint: Option<String>,
    #[serde(default)]
    pub rpc_endpoint_env: Option<String>,
    #[serde(default)]
    pub per_discriminator: Option<usize>,
    #[serde(default)]
    pub discriminator_bytes: Option<usize>,
    #[serde(default)]
    pub expected_discriminators: Vec<DiscriminatorSpec>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub max_signatures: Option<usize>,
    #[serde(default)]
    pub include_failed: bool,
    #[serde(default)]
    pub allow_incomplete: bool,
    #[serde(default)]
    pub required_active_features: Vec<String>,
    #[serde(default)]
    pub required_inactive_features: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CorpusSource {
    Explicit,
    ProgramTopLevel,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CorpusTransaction {
    pub signature: String,
    pub label: Option<String>,
    pub discriminator: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DiscriminatorSpec {
    pub discriminator: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OracleSpec {
    pub status: Option<OracleMode>,
    pub post_accounts: Option<OracleMode>,
    pub return_data: Option<OracleMode>,
    pub compute_units: Option<ComputeUnitOracle>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OracleMode {
    Exact,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum ComputeUnitOracle {
    Exact,
    Threshold { max_delta: u64 },
    MaxIncrease { max_increase: u64 },
    MaxRatio { numerator: u64, denominator: u64 },
}

impl CaliperSpec {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("failed to read caliper spec {}", path.display()))?;
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("caliper spec {} is not valid UTF-8", path.display()))?;
        let spec: Self = toml::from_str(text)
            .with_context(|| format!("failed to parse caliper spec {}", path.display()))?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            anyhow::bail!("unsupported caliper schema_version {}", self.schema_version);
        }
        if self.name.trim().is_empty() {
            anyhow::bail!("caliper name must not be empty");
        }
        if self.endpoint.is_some() && self.endpoint_env.is_some() {
            anyhow::bail!("endpoint and endpoint_env are mutually exclusive");
        }
        match self.corpus.source {
            CorpusSource::Explicit => {
                if self.corpus.transactions.is_empty() {
                    anyhow::bail!("explicit corpus must contain at least one transaction");
                }
            }
            CorpusSource::ProgramTopLevel => {
                let Some(program_id) = &self.corpus.program_id else {
                    anyhow::bail!("program-top-level corpus requires corpus.program_id");
                };
                program_id
                    .parse::<solana_address::Address>()
                    .with_context(|| {
                        format!("corpus.program_id is not a valid Solana address: {program_id}")
                    })?;
                let per_discriminator = self.corpus.per_discriminator.unwrap_or(100);
                if per_discriminator == 0 {
                    anyhow::bail!("corpus.per_discriminator must be greater than zero");
                }
                let discriminator_bytes = self.corpus.discriminator_bytes.unwrap_or(1);
                if discriminator_bytes == 0 || discriminator_bytes > 8 {
                    anyhow::bail!("corpus.discriminator_bytes must be between 1 and 8");
                }
                if self.corpus.expected_discriminators.is_empty()
                    && self.corpus.max_signatures.is_none()
                {
                    anyhow::bail!(
                        "program-top-level corpus without expected_discriminators requires max_signatures"
                    );
                }
                if !self.corpus.required_inactive_features.is_empty()
                    && self.corpus.before.is_none()
                    && self.corpus.max_signatures.is_none()
                {
                    anyhow::bail!(
                        "program-top-level corpus with required_inactive_features requires before or max_signatures"
                    );
                }
                if self.corpus.rpc_endpoint.is_some() && self.corpus.rpc_endpoint_env.is_some() {
                    anyhow::bail!(
                        "corpus.rpc_endpoint and corpus.rpc_endpoint_env are mutually exclusive"
                    );
                }
            }
        }
        for feature in self
            .corpus
            .required_active_features
            .iter()
            .chain(self.corpus.required_inactive_features.iter())
        {
            feature
                .parse::<solana_address::Address>()
                .with_context(|| format!("corpus feature id is not a valid address: {feature}"))?;
        }
        if let Some(program) = &self.program {
            program
                .id
                .parse::<solana_address::Address>()
                .with_context(|| {
                    format!("program.id is not a valid Solana address: {}", program.id)
                })?;
            match (program.current, program.candidate_elf.is_some()) {
                (true, true) => {
                    anyhow::bail!(
                        "program.current and program.candidate_elf are mutually exclusive"
                    )
                }
                (false, false) => {
                    anyhow::bail!(
                        "program must set either current = true or candidate_elf = \"...\""
                    )
                }
                _ => {}
            }
            if program.baseline_elf.is_some() && program.candidate_elf.is_none() {
                anyhow::bail!("program.baseline_elf requires program.candidate_elf");
            }
            if program.baseline_elf.is_some() && program.current {
                anyhow::bail!("program.baseline_elf cannot be used with program.current");
            }
            if !program.current && program.dump_dir.is_some() {
                anyhow::bail!("program.dump_dir is only valid when program.current = true");
            }
        }
        if let Some(OracleSpec {
            compute_units:
                Some(ComputeUnitOracle::MaxRatio {
                    numerator,
                    denominator,
                }),
            ..
        }) = &self.oracle
        {
            if *denominator == 0 {
                anyhow::bail!("oracle.compute_units.denominator must be greater than zero");
            }
            if *numerator == 0 {
                anyhow::bail!("oracle.compute_units.numerator must be greater than zero");
            }
        }
        Ok(())
    }

    pub fn endpoint(&self) -> Result<ResolvedEndpoint> {
        resolve_endpoint(
            self.endpoint.as_deref(),
            self.endpoint_env.as_deref(),
            "spec.endpoint",
        )
    }

    pub fn corpus_rpc_endpoint(&self) -> Result<ResolvedEndpoint> {
        if self.corpus.rpc_endpoint.is_some() || self.corpus.rpc_endpoint_env.is_some() {
            return resolve_endpoint(
                self.corpus.rpc_endpoint.as_deref(),
                self.corpus.rpc_endpoint_env.as_deref(),
                "corpus.rpc_endpoint",
            );
        }
        self.endpoint()
    }

    pub fn cache_dir_path(&self) -> PathBuf {
        self.cache_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(".caliper/fixtures"))
    }

    pub fn corpus_sha256(&self) -> Result<String> {
        #[derive(Serialize)]
        struct LockIdentity<'a> {
            endpoint_identity: &'a str,
            corpus_rpc_endpoint_identity: &'a str,
            corpus: &'a CorpusSpec,
        }

        let endpoint = self.endpoint()?;
        let corpus_rpc_endpoint = self.corpus_rpc_endpoint()?;
        let mut corpus = self.corpus.clone();
        corpus.rpc_endpoint = None;
        corpus.rpc_endpoint_env = None;
        let identity = LockIdentity {
            endpoint_identity: &endpoint.identity,
            corpus_rpc_endpoint_identity: &corpus_rpc_endpoint.identity,
            corpus: &corpus,
        };
        let bytes = toml::to_string(&identity).context("failed to serialize caliper corpus")?;
        Ok(hex::encode(Sha256::digest(bytes.as_bytes())))
    }

    pub fn validate_program_artifacts(&self) -> Result<()> {
        let Some(program) = &self.program else {
            return Ok(());
        };

        for (label, path) in [
            ("program.baseline_elf", program.baseline_elf.as_ref()),
            ("program.candidate_elf", program.candidate_elf.as_ref()),
        ] {
            let Some(path) = path else {
                continue;
            };
            validate_elf_file(path, label)?;
        }

        Ok(())
    }

    pub fn program_mode(&self) -> &'static str {
        let Some(program) = &self.program else {
            return "historical-only";
        };
        if program.current {
            "fixture-current"
        } else if program.baseline_elf.is_some() {
            "explicit-baseline"
        } else {
            "candidate"
        }
    }

    pub fn replacements(&self) -> Result<Vec<ProgramReplacement>> {
        let Some(program) = &self.program else {
            return Ok(Vec::new());
        };
        let program_id = program
            .id
            .parse()
            .with_context(|| format!("program.id is not a valid Solana address: {}", program.id))?;
        let replacement = if program.current {
            ProgramReplacement::current(
                program_id,
                Some(
                    program
                        .dump_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(".caliper/programs/current")),
                ),
            )
        } else {
            let candidate_elf = program
                .candidate_elf
                .clone()
                .ok_or_else(|| anyhow::anyhow!("program.candidate_elf is required"))?;
            ProgramReplacement::elf_path(program_id, candidate_elf)
        };
        Ok(vec![replacement])
    }

    pub fn baseline_replacements(&self) -> Result<Vec<ProgramReplacement>> {
        let Some(program) = &self.program else {
            return Ok(Vec::new());
        };
        let Some(baseline_elf) = &program.baseline_elf else {
            return Ok(Vec::new());
        };
        let program_id = program
            .id
            .parse()
            .with_context(|| format!("program.id is not a valid Solana address: {}", program.id))?;
        Ok(vec![ProgramReplacement::elf_path(
            program_id,
            baseline_elf.clone(),
        )])
    }

    pub fn sha256(&self) -> Result<String> {
        let bytes = toml::to_string(self).context("failed to serialize caliper spec")?;
        Ok(hex::encode(Sha256::digest(bytes.as_bytes())))
    }

    pub fn oracle_policy(&self) -> OraclePolicy {
        OraclePolicy::from_spec(self.oracle.as_ref())
    }
}
