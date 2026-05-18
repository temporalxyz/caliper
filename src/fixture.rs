use {
    anyhow::Result,
    wincode::{containers::Vec as WincodeVec, len::BincodeLen, SchemaRead, SchemaWrite},
};

pub type PubkeyBytes = [u8; 32];
pub type HashBytes = [u8; 32];
pub type SignatureBytes = [u8; 64];

pub(crate) const FIXTURE_ACCOUNT_FLAG_EXECUTABLE: u8 = 1 << 0;

#[derive(SchemaWrite, SchemaRead)]
pub struct TransactionFixture {
    pub schema_version: u32,

    pub slot: u64,
    pub recent_blockhash: HashBytes,
    pub signature: SignatureBytes,

    #[wincode(with = "WincodeVec<u8, BincodeLen>")]
    pub client_version: Vec<u8>,

    #[wincode(with = "WincodeVec<PubkeyBytes, BincodeLen>")]
    pub enabled_features: Vec<PubkeyBytes>,

    pub lamports_per_signature: u64,

    #[wincode(with = "WincodeVec<u8, BincodeLen>")]
    pub transaction: Vec<u8>,

    #[wincode(with = "WincodeVec<PubkeyBytes, BincodeLen>")]
    pub alt_writable: Vec<PubkeyBytes>,
    #[wincode(with = "WincodeVec<PubkeyBytes, BincodeLen>")]
    pub alt_readonly: Vec<PubkeyBytes>,

    #[wincode(with = "WincodeVec<FixtureAccount, BincodeLen>")]
    pub pre_accounts: Vec<FixtureAccount>,

    #[wincode(with = "WincodeVec<FixtureProgramData, BincodeLen>")]
    pub programs: Vec<FixtureProgramData>,

    pub sysvars: std::sync::Arc<Vec<FixtureSysvar>>,

    pub result: ExecutionResult,

    #[wincode(with = "WincodeVec<FixtureAccount, BincodeLen>")]
    pub post_accounts: Vec<FixtureAccount>,
}

#[derive(SchemaWrite, SchemaRead)]
pub struct FixtureAccount {
    pub pubkey: PubkeyBytes,
    pub owner: PubkeyBytes,
    pub lamports: u64,
    pub rent_epoch: u64,
    pub flags: u8,
    pub data: FixtureBlob,
}

impl FixtureAccount {
    pub fn is_executable(&self) -> bool {
        self.flags & FIXTURE_ACCOUNT_FLAG_EXECUTABLE != 0
    }
}

#[derive(SchemaWrite, SchemaRead)]
pub struct FixtureProgramData {
    pub program_id: PubkeyBytes,
    pub programdata: FixtureBlob,
}

#[derive(SchemaWrite, SchemaRead)]
pub struct FixtureSysvar {
    pub sysvar_id: PubkeyBytes,
    #[wincode(with = "WincodeVec<u8, BincodeLen>")]
    pub data: Vec<u8>,
}

#[derive(SchemaWrite, SchemaRead)]
pub enum FixtureBlob {
    Inline(Vec<u8>),
    Hash([u8; 32]),
}

impl FixtureBlob {
    pub fn inline_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Inline(bytes) => Some(bytes),
            Self::Hash(_) => None,
        }
    }
}

#[derive(SchemaWrite, SchemaRead)]
pub struct ExecutionResult {
    #[wincode(with = "WincodeVec<u8, BincodeLen>")]
    pub status: Vec<u8>,

    pub compute_units_consumed: u64,

    pub return_data_program: PubkeyBytes,
    #[wincode(with = "WincodeVec<u8, BincodeLen>")]
    pub return_data: Vec<u8>,
}

impl TransactionFixture {
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let config = wincode::config::Configuration::default().disable_preallocation_size_limit();
        Ok(wincode::config::deserialize(bytes, config)?)
    }
}
