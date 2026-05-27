use {
    crate::x402::{endpoint_path, RequestSigner},
    anyhow::{anyhow, Context, Result},
    base64::prelude::*,
    serde::Deserialize,
    serde_json::{json, Value},
    sha2::{Digest, Sha256},
    solana_address::Address,
    std::{fs, path::PathBuf},
};

/// Build a `ureq` POST request for `endpoint`, attaching the four x402 spend
/// headers when a payer is configured. Shared by every gated JSON-RPC call so
/// the signing logic lives in exactly one place.
fn signed_post(endpoint: &str, signer: Option<&RequestSigner>) -> Result<ureq::Request> {
    let request = ureq::post(endpoint);
    let Some(signer) = signer else {
        return Ok(request);
    };
    let path = endpoint_path(endpoint);
    let headers = signer.sign_request(&path)?;
    Ok(request
        .set("X-Wallet", &headers.wallet)
        .set("X-Timestamp", &headers.timestamp)
        .set("X-Nonce", &headers.nonce)
        .set("X-Signature", &headers.signature))
}

#[derive(Debug, Clone)]
pub struct CachedFixture {
    pub bytes: Vec<u8>,
    pub sha256: String,
}

pub struct FixtureCache {
    root: PathBuf,
    signer: Option<RequestSigner>,
}

#[derive(Debug, Clone)]
pub struct SignatureInfo {
    pub signature: String,
    pub slot: u64,
    pub err: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct RpcTransaction {
    pub bytes: Vec<u8>,
    pub slot: u64,
    pub alt_writable: Vec<Address>,
    pub alt_readonly: Vec<Address>,
}

impl FixtureCache {
    pub fn new(root: PathBuf) -> Self {
        Self { root, signer: None }
    }

    /// Attach a resolved x402 payer used to sign gated fixture fetches.
    pub fn with_signer(mut self, signer: Option<RequestSigner>) -> Self {
        self.signer = signer;
        self
    }

    /// The resolved x402 payer, if any, for signing direct JSON-RPC calls.
    pub fn signer(&self) -> Option<&RequestSigner> {
        self.signer.as_ref()
    }

    pub fn load_or_fetch(&self, signature: &str, endpoint: &str) -> Result<CachedFixture> {
        let by_signature = self
            .root
            .join("by-signature")
            .join(format!("{signature}.bin"));
        if by_signature.exists() {
            return self.load_by_signature(signature);
        }

        let bytes = fetch_fixture_bytes(signature, endpoint, self.signer.as_ref())?;
        let sha256 = sha256_hex(&bytes);
        let by_hash = self.root.join("by-hash").join(format!("{sha256}.bin"));

        fs::create_dir_all(
            by_signature
                .parent()
                .context("signature cache path has no parent")?,
        )?;
        fs::create_dir_all(by_hash.parent().context("hash cache path has no parent")?)?;
        fs::write(&by_hash, &bytes)
            .with_context(|| format!("failed to write {}", by_hash.display()))?;
        fs::write(&by_signature, &bytes)
            .with_context(|| format!("failed to write {}", by_signature.display()))?;

        Ok(CachedFixture { bytes, sha256 })
    }

    pub fn load_by_signature(&self, signature: &str) -> Result<CachedFixture> {
        let by_signature = self
            .root
            .join("by-signature")
            .join(format!("{signature}.bin"));
        let bytes = fs::read(&by_signature)
            .with_context(|| format!("failed to read {}", by_signature.display()))?;
        Ok(CachedFixture {
            sha256: sha256_hex(&bytes),
            bytes,
        })
    }
}

pub fn fetch_signatures_for_address(
    endpoint: &str,
    address: &str,
    before: Option<&str>,
    until: Option<&str>,
    limit: usize,
    signer: Option<&RequestSigner>,
) -> Result<Vec<SignatureInfo>> {
    let limit = limit.clamp(1, 1000);
    let mut config = json!({ "limit": limit });
    if let Some(before) = before {
        config["before"] = Value::String(before.to_string());
    }
    if let Some(until) = until {
        config["until"] = Value::String(until.to_string());
    }

    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignaturesForAddress",
        "params": [address, config],
    });

    let response: Value = signed_post(endpoint, signer)?
        .send_json(request)
        .with_context(|| format!("RPC getSignaturesForAddress failed for {address}"))?
        .into_json()
        .context("RPC response was not JSON")?;

    if let Some(error) = response.get("error") {
        return Err(anyhow!(
            "RPC returned getSignaturesForAddress error for {address}: {error}"
        ));
    }

    let Some(result) = response.get("result") else {
        return Err(anyhow!(
            "RPC did not return signatures for {address}; result was missing"
        ));
    };

    let entries: Vec<RpcSignatureInfo> = serde_json::from_value(result.clone())
        .context("RPC signature list had unexpected shape")?;
    Ok(entries
        .into_iter()
        .map(|entry| SignatureInfo {
            signature: entry.signature,
            slot: entry.slot,
            err: entry.err,
        })
        .collect())
}

pub fn fetch_transaction(
    endpoint: &str,
    signature: &str,
    signer: Option<&RequestSigner>,
) -> Result<Option<RpcTransaction>> {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getTransaction",
        "params": [
            signature,
            {
                "encoding": "base64",
                "commitment": "finalized",
                "maxSupportedTransactionVersion": 0
            }
        ],
    });

    let response: Value = signed_post(endpoint, signer)?
        .send_json(request)
        .with_context(|| format!("RPC getTransaction failed for {signature}"))?
        .into_json()
        .context("RPC getTransaction response was not JSON")?;

    if let Some(error) = response.get("error") {
        return Err(anyhow!(
            "RPC returned getTransaction error for {signature}: {error}"
        ));
    }

    let Some(result) = response.get("result") else {
        return Err(anyhow!(
            "RPC getTransaction response for {signature} was missing result"
        ));
    };
    if result.is_null() {
        return Ok(None);
    }

    let slot = result
        .get("slot")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("RPC getTransaction result for {signature} was missing slot"))?;
    let encoded = result
        .get("transaction")
        .and_then(Value::as_array)
        .and_then(|transaction| transaction.first())
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!("RPC getTransaction result for {signature} was missing base64 transaction")
        })?;
    let bytes = BASE64_STANDARD
        .decode(encoded)
        .with_context(|| format!("RPC transaction for {signature} was not valid base64"))?;
    let loaded = result
        .get("meta")
        .and_then(|meta| meta.get("loadedAddresses"));
    let alt_writable = parse_loaded_addresses(loaded, "writable", signature)?;
    let alt_readonly = parse_loaded_addresses(loaded, "readonly", signature)?;

    Ok(Some(RpcTransaction {
        bytes,
        slot,
        alt_writable,
        alt_readonly,
    }))
}

fn fetch_fixture_bytes(
    signature: &str,
    endpoint: &str,
    signer: Option<&RequestSigner>,
) -> Result<Vec<u8>> {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getTransactionFixture",
        "params": [signature],
    });

    let response: Value = signed_post(endpoint, signer)?
        .send_json(request)
        .with_context(|| format!("Penrose request failed for {signature}"))?
        .into_json()
        .context("Penrose response was not JSON")?;

    if let Some(error) = response.get("error") {
        return Err(anyhow!(
            "Penrose returned RPC error for {signature}: {error}"
        ));
    }

    let Some(encoded) = response.get("result").and_then(Value::as_str) else {
        return Err(anyhow!(
            "Penrose did not return a fixture for {signature}; result was {}",
            response.get("result").unwrap_or(&Value::Null)
        ));
    };

    BASE64_STANDARD
        .decode(encoded)
        .context("Penrose fixture was not valid base64")
}

fn parse_loaded_addresses(
    loaded_addresses: Option<&Value>,
    field: &str,
    signature: &str,
) -> Result<Vec<Address>> {
    let Some(loaded_addresses) = loaded_addresses else {
        return Ok(Vec::new());
    };
    let Some(addresses) = loaded_addresses.get(field).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    addresses
        .iter()
        .map(|address| {
            let raw = address.as_str().ok_or_else(|| {
                anyhow!("RPC loaded address {field} entry for {signature} was not a string")
            })?;
            raw.parse()
                .with_context(|| format!("invalid RPC loaded address {raw} for {signature}"))
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcSignatureInfo {
    signature: String,
    slot: u64,
    err: Option<Value>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
