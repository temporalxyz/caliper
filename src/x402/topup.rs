//! `caliper topup` — refill x402 credits by paying USDC over the x402 protocol.
//!
//! This is the only place async and `reqwest` are used. The synchronous caller
//! creates a local Tokio runtime and blocks on the async flow, so Caliper's
//! `fn main()` stays synchronous.

use {
    super::{endpoint_path, KEYPAIR_ENV, RPC_URL_ENV},
    crate::x402::DEFAULT_RPC_URL,
    anyhow::{anyhow, Context, Result},
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_keypair::Keypair,
    solana_signer::Signer,
    std::{env, sync::Arc},
    x402_chain_solana::v2_solana_exact::client::V2SolanaExactClient,
    x402_reqwest::{ReqwestWithPayments, ReqwestWithPaymentsBuild, X402Client},
};

/// Run the topup flow against `<endpoint>` (the gated endpoint URL). The topup
/// request is sent to the endpoint's `/topup` path with `X-Wallet` set, letting
/// the x402 middleware handle the `402 -> pay -> retry` round-trip.
pub fn topup(endpoint: &str) -> Result<()> {
    let secret = match env::var(KEYPAIR_ENV) {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => {
            return Err(anyhow!(
                "{KEYPAIR_ENV} must be set to a base58 payer keypair to run `caliper topup`"
            ));
        }
    };

    // `from_base58_string` panics on malformed input; validate base58 first.
    bs58::decode(&secret)
        .into_vec()
        .map_err(|_| anyhow!("{KEYPAIR_ENV} is not valid base58"))?;
    let keypair = Keypair::from_base58_string(&secret);
    let wallet = keypair.pubkey().to_string();

    let rpc_url = match env::var(RPC_URL_ENV) {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => DEFAULT_RPC_URL.to_string(),
    };

    let topup_url = topup_url(endpoint);

    let runtime = tokio::runtime::Runtime::new().context("failed to start Tokio runtime")?;
    runtime.block_on(run_topup(keypair, rpc_url, topup_url, wallet))
}

/// Derive the `<endpoint-base>/topup` URL from the gated endpoint URL.
fn topup_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    let path = endpoint_path(endpoint);
    if path == "/" {
        format!("{trimmed}/topup")
    } else {
        // Replace the trailing path segment with `topup`, keeping the origin.
        let without_path = trimmed
            .strip_suffix(path.trim_end_matches('/'))
            .unwrap_or(trimmed)
            .trim_end_matches('/');
        format!("{without_path}/topup")
    }
}

async fn run_topup(
    keypair: Keypair,
    rpc_url: String,
    topup_url: String,
    wallet: String,
) -> Result<()> {
    let keypair = Arc::new(keypair);
    let rpc_client = Arc::new(RpcClient::new(rpc_url));

    let x402_client = X402Client::new().register(V2SolanaExactClient::new(keypair, rpc_client));

    let http_client = reqwest::Client::new().with_payments(x402_client).build();

    let response = http_client
        .post(&topup_url)
        .header("X-Wallet", &wallet)
        .send()
        .await
        .with_context(|| format!("topup request to {topup_url} failed"))?;

    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("topup failed: HTTP {status}: {body}"));
    }

    println!("topup ok: HTTP {status}");
    if !body.trim().is_empty() {
        println!("{body}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::topup_url;

    #[test]
    fn derives_topup_url_from_rpc_path() {
        assert_eq!(
            topup_url("https://delorean.temporal.xyz/rpc"),
            "https://delorean.temporal.xyz/topup"
        );
    }

    #[test]
    fn derives_topup_url_from_keyed_path() {
        assert_eq!(
            topup_url("https://delorean.temporal.xyz/pr1mr0s3"),
            "https://delorean.temporal.xyz/topup"
        );
    }

    #[test]
    fn derives_topup_url_without_path() {
        assert_eq!(
            topup_url("https://delorean.temporal.xyz"),
            "https://delorean.temporal.xyz/topup"
        );
    }
}
