//! x402 payment support for gated Delorean/Penrose endpoints.
//!
//! Two paths are supported:
//!
//! - **Spend** ([`RequestSigner`]): every gated JSON-RPC request carries four
//!   headers (`X-Wallet`, `X-Timestamp`, `X-Nonce`, `X-Signature`) proving the
//!   payer authorized that exact request. This path is fully synchronous and is
//!   threaded through the normal replay/lock flow alongside the endpoint URL.
//! - **Topup** ([`topup`]): an occasional, isolated async operation that pays
//!   USDC over the x402 protocol to refill credits. It is the only place async
//!   and `reqwest` are used.
//!
//! The payer keypair is read from `CALIPER_X402_KEYPAIR` (base58 secret key).
//! It is optional: when unset, Caliper behaves exactly as before. The key is
//! never logged or printed.

use {
    anyhow::{anyhow, Context, Result},
    solana_keypair::Keypair,
    solana_signer::Signer,
    std::{
        env,
        time::{SystemTime, UNIX_EPOCH},
    },
};

mod topup;

pub use topup::topup;

/// Environment variable holding the base58-encoded payer secret key.
pub const KEYPAIR_ENV: &str = "CALIPER_X402_KEYPAIR";
/// Environment variable holding the Solana mainnet RPC URL used for topup.
pub const RPC_URL_ENV: &str = "CALIPER_X402_RPC_URL";
/// Default mainnet RPC URL used by `caliper topup` when [`RPC_URL_ENV`] is unset.
pub const DEFAULT_RPC_URL: &str = "https://api.mainnet-beta.solana.com";

/// Signed headers attached to a single gated request.
pub struct SignedHeaders {
    pub wallet: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
}

/// Resolved payer used to sign outbound gated requests.
///
/// Resolved once (like the endpoint) and threaded alongside it. When the
/// keypair env var is absent, [`RequestSigner::from_env`] returns `None` and no
/// headers are added.
pub struct RequestSigner {
    keypair: Keypair,
}

impl RequestSigner {
    /// Resolve the payer from [`KEYPAIR_ENV`].
    ///
    /// Returns `Ok(None)` when the variable is absent so the caller behaves
    /// exactly as it does today. Returns an error when present but invalid.
    pub fn from_env() -> Result<Option<Self>> {
        let raw = match env::var(KEYPAIR_ENV) {
            Ok(value) => value,
            Err(env::VarError::NotPresent) => return Ok(None),
            Err(env::VarError::NotUnicode(_)) => {
                return Err(anyhow!(
                    "environment variable {KEYPAIR_ENV} is not valid Unicode"
                ));
            }
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        Self::from_base58(trimmed).map(Some)
    }

    /// Build a signer from a base58-encoded secret key.
    fn from_base58(secret: &str) -> Result<Self> {
        // `from_base58_string` panics on malformed input, so validate the
        // base58 payload first to surface a clean error instead.
        let decoded = bs58::decode(secret)
            .into_vec()
            .map_err(|_| anyhow!("{KEYPAIR_ENV} is not valid base58"))?;
        let keypair = Keypair::try_from(decoded.as_slice())
            .map_err(|_| anyhow!("{KEYPAIR_ENV} is not a valid Solana keypair"))?;
        Ok(Self { keypair })
    }

    /// The payer wallet address, base58-encoded.
    pub fn wallet(&self) -> String {
        self.keypair.pubkey().to_string()
    }

    /// Produce signed headers for `POST <path>` using the current clock and a
    /// fresh random nonce.
    pub fn sign_request(&self, path: &str) -> Result<SignedHeaders> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system time is before UNIX_EPOCH")?
            .as_millis()
            .to_string();
        let nonce = generate_nonce();
        Ok(self.sign_request_with(path, &timestamp, &nonce))
    }

    /// Deterministic signing core, used by [`sign_request`] and unit tests.
    fn sign_request_with(&self, path: &str, timestamp: &str, nonce: &str) -> SignedHeaders {
        let message = signing_message("POST", path, timestamp, nonce);
        let signature = self.keypair.sign_message(message.as_bytes());
        SignedHeaders {
            wallet: self.wallet(),
            timestamp: timestamp.to_string(),
            nonce: nonce.to_string(),
            signature: bs58::encode(signature.as_ref()).into_string(),
        }
    }
}

/// The exact UTF-8 string that is Ed25519-signed for a gated request.
fn signing_message(method: &str, path: &str, timestamp: &str, nonce: &str) -> String {
    format!("{method} {path}\n{timestamp}\n{nonce}")
}

/// Extract the URL pathname from an endpoint string (everything after the
/// host). Returns `/` when there is no path component.
pub fn endpoint_path(endpoint: &str) -> String {
    let rest = match endpoint.split_once("://") {
        Some((_, rest)) => rest,
        None => endpoint,
    };
    // Drop the authority (host[:port][/...]) then keep from the first `/`.
    match rest.find('/') {
        Some(index) => {
            let path = &rest[index..];
            let path = path.split(['?', '#']).next().unwrap_or(path);
            if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            }
        }
        None => "/".to_string(),
    }
}

/// Generate a unique random nonce string for a single request.
fn generate_nonce() -> String {
    // Combine a high-resolution timestamp with the keypair-independent process
    // entropy of a fresh keypair's pubkey. This avoids pulling in a separate
    // RNG dependency while remaining unique per request.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let random = Keypair::new().pubkey().to_string();
    format!("{now:x}-{random}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic 32-byte seed -> 64-byte ed25519 keypair via Keypair::new_from_array.
    fn test_signer() -> RequestSigner {
        let keypair = Keypair::new_from_array([7u8; 32]);
        RequestSigner { keypair }
    }

    #[test]
    fn builds_exact_signing_message() {
        assert_eq!(
            signing_message("POST", "/rpc", "1700000000000", "nonce-abc"),
            "POST /rpc\n1700000000000\nnonce-abc"
        );
    }

    #[test]
    fn endpoint_path_extracts_pathname() {
        assert_eq!(endpoint_path("https://delorean.temporal.xyz/rpc"), "/rpc");
        assert_eq!(
            endpoint_path("https://delorean.temporal.xyz/pr1mr0s3"),
            "/pr1mr0s3"
        );
        assert_eq!(endpoint_path("https://delorean.temporal.xyz"), "/");
        assert_eq!(endpoint_path("https://delorean.temporal.xyz/"), "/");
        assert_eq!(
            endpoint_path("https://host.example/rpc?token=secret"),
            "/rpc"
        );
    }

    #[test]
    fn signature_verifies_for_known_inputs() {
        let signer = test_signer();
        let timestamp = "1700000000000";
        let nonce = "fixed-nonce";
        let headers = signer.sign_request_with("/rpc", timestamp, nonce);

        // Message must be exactly "<METHOD> <path>\n<timestamp>\n<nonce>".
        let message = signing_message("POST", "/rpc", timestamp, nonce);
        assert_eq!(message, "POST /rpc\n1700000000000\nfixed-nonce");

        assert_eq!(headers.timestamp, timestamp);
        assert_eq!(headers.nonce, nonce);
        assert_eq!(headers.wallet, signer.wallet());

        // The base58 signature must verify against the wallet pubkey.
        let sig_bytes = bs58::decode(&headers.signature)
            .into_vec()
            .expect("signature is base58");
        let signature =
            solana_signature::Signature::try_from(sig_bytes.as_slice()).expect("64-byte signature");
        assert!(signature.verify(signer.keypair.pubkey().as_ref(), message.as_bytes()));
    }

    #[test]
    fn nonces_are_unique() {
        assert_ne!(generate_nonce(), generate_nonce());
    }
}
