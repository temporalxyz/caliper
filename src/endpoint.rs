use {
    anyhow::{anyhow, Result},
    serde::Serialize,
    std::env,
};

const FULL_URL_ENVS: &[&str] = &[
    "CALIPER_DELOREAN_RPC_URL",
    "CANARY_DELOREAN_RPC_URL",
    "DELOREAN_RPC_URL",
    "TEMPORAL_PENROSE_URL",
];

const BASE_KEY_ENVS: &[(&str, &str)] = &[
    ("CALIPER_DELOREAN_RPC_BASE_URL", "CALIPER_DELOREAN_RPC_KEY"),
    ("CANARY_DELOREAN_RPC_BASE_URL", "CANARY_DELOREAN_RPC_KEY"),
    ("DELOREAN_RPC_BASE_URL", "DELOREAN_RPC_KEY"),
    ("TEMPORAL_PENROSE_BASE_URL", "TEMPORAL_PENROSE_KEY"),
];

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedEndpoint {
    pub url: String,
    pub identity: String,
    pub source: String,
}

impl ResolvedEndpoint {
    pub fn display(&self) -> String {
        format!("{} ({})", self.identity, self.source)
    }
}

pub fn resolve_endpoint(
    explicit_url: Option<&str>,
    explicit_env: Option<&str>,
    context: &str,
) -> Result<ResolvedEndpoint> {
    if let Some(url) = explicit_url {
        return endpoint_from_url(url, context);
    }

    if let Some(env_name) = explicit_env {
        return endpoint_from_env(env_name);
    }

    for env_name in FULL_URL_ENVS {
        if let Some(endpoint) = maybe_endpoint_from_env(env_name)? {
            return Ok(endpoint);
        }
    }

    for (base_env, key_env) in BASE_KEY_ENVS {
        let base = read_env_optional(base_env)?;
        let key = read_env_optional(key_env)?;
        match (base, key) {
            (Some(base), Some(key)) => {
                let url = join_base_and_key(&base, &key);
                return endpoint_from_url(&url, &format!("{base_env}+{key_env}"));
            }
            (None, None) => {}
            _ => {
                return Err(anyhow!(
                    "incomplete Delorean RPC env config: set both {base_env} and {key_env}, or set CALIPER_DELOREAN_RPC_URL"
                ));
            }
        }
    }

    Err(anyhow!(
        "missing Delorean RPC endpoint. Set CALIPER_DELOREAN_RPC_URL, or set CALIPER_DELOREAN_RPC_BASE_URL plus CALIPER_DELOREAN_RPC_KEY"
    ))
}

fn endpoint_from_env(env_name: &str) -> Result<ResolvedEndpoint> {
    let url = read_env_required(env_name)?;
    endpoint_from_url(&url, env_name)
}

fn maybe_endpoint_from_env(env_name: &str) -> Result<Option<ResolvedEndpoint>> {
    let Some(url) = read_env_optional(env_name)? else {
        return Ok(None);
    };
    endpoint_from_url(&url, env_name).map(Some)
}

fn endpoint_from_url(url: &str, source: &str) -> Result<ResolvedEndpoint> {
    let url = url.trim();
    if url.is_empty() {
        return Err(anyhow!("Delorean RPC endpoint from {source} is empty"));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(anyhow!(
            "Delorean RPC endpoint from {source} must start with http:// or https://"
        ));
    }
    let host = endpoint_host(url)
        .ok_or_else(|| anyhow!("Delorean RPC endpoint from {source} must include a host"))?;
    if host.trim().is_empty() {
        return Err(anyhow!(
            "Delorean RPC endpoint from {source} must include a host"
        ));
    }
    Ok(ResolvedEndpoint {
        url: url.to_string(),
        identity: redact_endpoint(url),
        source: source.to_string(),
    })
}

fn read_env_required(env_name: &str) -> Result<String> {
    read_env_optional(env_name)?
        .ok_or_else(|| anyhow!("environment variable {env_name} is not set"))
}

fn read_env_optional(env_name: &str) -> Result<Option<String>> {
    match env::var(env_name) {
        Ok(value) if value.trim().is_empty() => {
            Err(anyhow!("environment variable {env_name} is set but empty"))
        }
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(anyhow!(
            "environment variable {env_name} is not valid Unicode"
        )),
    }
}

fn join_base_and_key(base: &str, key: &str) -> String {
    format!(
        "{}/{}",
        base.trim().trim_end_matches('/'),
        key.trim().trim_start_matches('/')
    )
}

fn redact_endpoint(url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let Some((scheme, rest)) = without_query.split_once("://") else {
        return "<redacted>".to_string();
    };
    let (authority, path) = rest
        .split_once('/')
        .map(|(authority, path)| (authority, Some(path)))
        .unwrap_or((rest, None));
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let base = format!("{scheme}://{host}");
    match path {
        Some(path) if !path.trim_matches('/').is_empty() => format!("{base}/<redacted>"),
        _ => base,
    }
}

fn endpoint_host(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    Some(authority.rsplit('@').next().unwrap_or(authority))
}

#[cfg(test)]
mod tests {
    use super::{endpoint_from_url, redact_endpoint};

    #[test]
    fn redacts_path_query_and_userinfo() {
        assert_eq!(
            redact_endpoint("https://user:pass@example.com/private-key?x=1"),
            "https://example.com/<redacted>"
        );
    }

    #[test]
    fn keeps_origin_without_path() {
        assert_eq!(
            redact_endpoint("https://example.com"),
            "https://example.com"
        );
    }

    #[test]
    fn rejects_endpoint_without_host() {
        let err = endpoint_from_url("https://", "test").unwrap_err();
        assert!(err.to_string().contains("must include a host"));
    }

    #[test]
    fn accepts_query_only_endpoint() {
        let endpoint = endpoint_from_url("https://example.com?token=secret", "test").unwrap();
        assert_eq!(endpoint.identity, "https://example.com");
    }
}
