//! A minimal bitcoind JSON-RPC client for the regtest dev panel.

use anyhow::{Context, bail};
use fedimint_core::util::SafeUrl;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct Bitcoind {
    url: SafeUrl,
    client: reqwest::Client,
}

impl Bitcoind {
    pub fn new(url: SafeUrl) -> Self {
        Self {
            url,
            client: reqwest::Client::new(),
        }
    }

    pub async fn call(&self, method: &str, params: Value) -> anyhow::Result<Value> {
        let mut url = self.url.clone().to_unsafe();

        let username = url.username().to_owned();
        let password = url.password().map(ToOwned::to_owned);

        url.set_username("")
            .ok()
            .context("The bitcoind URL cannot carry credentials")?;
        url.set_password(None)
            .ok()
            .context("The bitcoind URL cannot carry credentials")?;

        let response = self
            .client
            .post(url)
            .basic_auth(username, password)
            .json(&json!({
                "jsonrpc": "1.0",
                "id": "fedimint-shrincs-inspector",
                "method": method,
                "params": params,
            }))
            .send()
            .await
            .context("Failed to reach bitcoind")?
            .json::<Value>()
            .await
            .context("bitcoind returned an invalid response")?;

        if let Some(error) = response.get("error").filter(|error| !error.is_null()) {
            bail!("bitcoind {method}: {error}");
        }

        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }
}
