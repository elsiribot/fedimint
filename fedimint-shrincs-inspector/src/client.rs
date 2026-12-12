//! Construction of the embedded fedimint client.

use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use fedimint_bip39::{Bip39RootSecretStrategy, Mnemonic};
use fedimint_client::secret::RootSecretStrategy;
use fedimint_client::{Client, ClientBuilder, ClientHandleArc, RootSecret};
use fedimint_connectors::ConnectorRegistry;
use fedimint_core::db::Database;
use fedimint_core::invite_code::InviteCode;
use rand::thread_rng;
use tracing::info;

use crate::{AppState, LOG_INSPECTOR};

async fn builder(state: &AppState) -> ClientBuilder {
    let mut builder = Client::builder()
        .await
        .with_iroh_enable_dht(false)
        .with_api_request_hook(state.api_log.hook());

    builder.with_module(fedimint_mintv2_client::MintClientInit);
    builder.with_module(fedimint_walletv2_client::WalletClientInit);

    builder
}

async fn connectors() -> ConnectorRegistry {
    ConnectorRegistry::build_from_client_defaults()
        .iroh_pkarr_dht(false)
        .bind()
        .await
}

async fn database(state: &AppState) -> anyhow::Result<Database> {
    Ok(
        fedimint_rocksdb::RocksDb::build(state.data_dir.join("client.db"))
            .open()
            .await
            .context("Failed to open the client database")?
            .into(),
    )
}

fn root_secret(mnemonic: &Mnemonic) -> RootSecret {
    RootSecret::StandardDoubleDerive(Bip39RootSecretStrategy::<12>::to_root_secret(mnemonic))
}

/// Open the client if it has joined a federation before, otherwise join the
/// federation of the invite code, if one is given.
pub async fn open_or_join(state: &Arc<AppState>, invite_code: Option<&str>) -> anyhow::Result<()> {
    let db = database(state).await?;

    let client = if Client::is_initialized(&db).await {
        let entropy = Client::load_decodable_client_secret::<Vec<u8>>(&db).await?;

        let mnemonic = Mnemonic::from_entropy(&entropy)?;

        builder(state)
            .await
            .open(connectors().await, db, root_secret(&mnemonic))
            .await?
    } else if let Some(invite_code) = invite_code {
        join_db(state, db, invite_code).await?
    } else {
        return Ok(());
    };

    info!(
        target: LOG_INSPECTOR,
        federation_id = %client.federation_id(),
        "Client is ready"
    );

    *state.client.write().await = Some(Arc::new(client));

    Ok(())
}

async fn join_db(
    state: &AppState,
    db: Database,
    invite_code: &str,
) -> anyhow::Result<fedimint_client::ClientHandle> {
    let invite_code = InviteCode::from_str(invite_code.trim()).context("Invalid invite code")?;

    let mnemonic = Bip39RootSecretStrategy::<12>::random(&mut thread_rng());

    Client::store_encodable_client_secret(&db, mnemonic.to_entropy()).await?;

    let client = builder(state)
        .await
        .preview(connectors().await, &invite_code)
        .await?
        .join(db, root_secret(&mnemonic))
        .await?;

    Ok(client)
}

/// Join a federation at runtime. Fails if the client has already joined one.
pub async fn join(state: &Arc<AppState>, invite_code: &str) -> anyhow::Result<ClientHandleArc> {
    let mut client = state.client.write().await;

    anyhow::ensure!(client.is_none(), "Already joined to a federation");

    let joined = Arc::new(join_db(state, database(state).await?, invite_code).await?);

    *client = Some(joined.clone());

    Ok(joined)
}
