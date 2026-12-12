//! The wallet side of the API: joining, balances, deposit addresses,
//! deposits, withdrawals and the regtest dev panel.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::Context;
use axum::Json;
use axum::extract::State;
use bitcoin::address::NetworkUnchecked;
use bitcoin::taproot::LeafVersion;
use bitcoin::{Address, TapLeafHash};
use fedimint_core::core::{Account, OperationId};
use fedimint_core::encoding::Encodable;
use fedimint_walletv2_client::{
    AddressClaimKey, FinalReceiveOperationState, FinalSendOperationState, ReceiveProgress,
    WalletClientModule, WalletOperationMeta,
};
use fedimint_walletv2_common::shrincs::{self, CONTROL_BLOCK, index_epoch};
use fedimint_walletv2_common::{StandardScript, WalletOutputV0};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::timeout;

use crate::bitcoind::Bitcoind;
use crate::script::disassemble;
use crate::{AppError, AppResult, AppState, inspect};

/// How long a request waits for the federation before reporting a value as
/// not available yet.
const PATIENCE: Duration = Duration::from_secs(3);

pub async fn status(State(state): State<Arc<AppState>>) -> AppResult {
    let dev = state.bitcoind.is_some();

    let Ok(client) = state.client().await else {
        return Ok(Json(json!({ "joined": false, "dev": dev })));
    };

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let config = client.config().await;

    let balance = client.get_balance_for_btc(Account::primary()).await?;

    let (block_count, feerate, total_value) = tokio::join!(
        timeout(PATIENCE, wallet.block_count()),
        timeout(PATIENCE, wallet.feerate()),
        timeout(PATIENCE, wallet.total_value()),
    );

    Ok(Json(json!({
        "joined": true,
        "dev": dev,
        "federation_id": client.federation_id().to_string(),
        "federation_name": config.global.federation_name(),
        "network": wallet.get_network().to_string(),
        "shrincs": wallet.config().descriptor.shrincs().is_some(),
        "balance_msat": balance.msats,
        "consensus_block_count": block_count.ok().and_then(Result::ok),
        "consensus_feerate_sat_per_kvb": feerate.ok().and_then(Result::ok).flatten(),
        "federation_value_sat": total_value.ok().and_then(Result::ok).map(bitcoin::Amount::to_sat),
    })))
}

#[derive(Deserialize)]
pub struct JoinRequest {
    invite_code: String,
}

pub async fn join(
    State(state): State<Arc<AppState>>,
    Json(request): Json<JoinRequest>,
) -> AppResult {
    let client = crate::client::join(&state, &request.invite_code).await?;

    Ok(Json(
        json!({ "federation_id": client.federation_id().to_string() }),
    ))
}

/// Everything that goes into one of our deposit addresses.
async fn address_details(wallet: &WalletClientModule, address: &Address) -> anyhow::Result<Value> {
    let (account, index, claim_key) = wallet
        .address_derivation(address)
        .await
        .context("Not one of our addresses")?;

    let epoch = index_epoch(index);

    let mut details = json!({
        "address": address.to_string(),
        "account": account,
        "index": index,
        "epoch": epoch,
        "index_in_epoch": index - shrincs::epoch_start_index(epoch),
        "script_pubkey": address.script_pubkey().to_hex_string(),
    });

    let (claim_pk, claim_key_number, grind) = match claim_key {
        AddressClaimKey::Tweak(tweak_key) => {
            details
                .as_object_mut()
                .expect("Details are an object")
                .insert("tweak_public_key".into(), json!(tweak_key.to_string()));

            return Ok(details);
        }
        AddressClaimKey::Shrincs {
            claim_pk,
            claim_key_number,
            grind,
        } => (claim_pk, claim_key_number, grind),
    };

    let key_sets = wallet.shrincs_key_sets().await?;

    let key_set = key_sets
        .key_sets
        .get(&epoch)
        .context("The key set of the address is not published")?;

    // The address commits to the hash of the claim key and the counter the
    // client ground to pass the receive filter. Hash-based keys cannot be
    // tweaked, so the script pushes and drops that hash instead.
    let tweak = shrincs::claim_tweak(&claim_pk, grind);

    let leaf_script = shrincs::leaf_script(key_set, &tweak);

    let leaf_hash = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);

    anyhow::ensure!(
        shrincs::address(key_set, &tweak, wallet.get_network()) == *address,
        "The address does not match its derivation"
    );

    let object = details.as_object_mut().expect("Details are an object");

    object.insert("claim_public_key".into(), json!(claim_pk));
    object.insert("claim_key_number".into(), json!(claim_key_number));
    object.insert("grind".into(), json!(grind));
    object.insert("tweak".into(), json!(tweak.to_string()));
    object.insert("key_set".into(), json!(key_set));
    object.insert("threshold".into(), json!(inspect::threshold(key_set.len())));
    object.insert("leaf_version".into(), json!("c0"));
    object.insert("leaf_script".into(), json!(leaf_script.to_hex_string()));
    object.insert("leaf_script_asm".into(), json!(disassemble(&leaf_script)));
    object.insert("leaf_script_size".into(), json!(leaf_script.len()));
    object.insert("leaf_hash".into(), json!(leaf_hash.to_string()));
    // A tree with a single leaf has the leaf hash as its Merkle root.
    object.insert("merkle_root".into(), json!(leaf_hash.to_string()));
    object.insert(
        "control_block".into(),
        json!(bitcoin::hex::DisplayHex::to_lower_hex_string(
            &CONTROL_BLOCK[..]
        )),
    );
    object.insert("active_epoch".into(), json!(key_sets.active_epoch));

    Ok(details)
}

/// Our deposit addresses, newest first. The first one is the address a new
/// deposit should go to.
pub async fn addresses(State(state): State<Arc<AppState>>) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    // Finding the first address means grinding keys until one passes the
    // federation's receive filter, which takes a moment after joining.
    let current = timeout(PATIENCE, wallet.receive(Account::primary()))
        .await
        .ok()
        .transpose()?;

    let mut addresses = Vec::new();

    for address in wallet.receive_addresses(Account::primary()).await {
        addresses.push(address_details(&wallet, &address).await?);
    }

    Ok(Json(json!({
        "current": current.map(|address| address.to_string()),
        "addresses": addresses,
    })))
}

/// Deposits the guardians can see that have not been claimed yet.
pub async fn deposits(State(state): State<Arc<AppState>>) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let progress = wallet.all_receive_progress().await;

    let deposits = progress
        .deposits
        .iter()
        .map(|(address, outpoint, progress)| {
            let progress = match progress {
                ReceiveProgress::Mempool { value } => json!({
                    "stage": "mempool",
                    "value_sat": value.to_sat(),
                }),
                ReceiveProgress::Confirming {
                    value,
                    height,
                    confirmations,
                    required,
                } => json!({
                    "stage": "confirming",
                    "value_sat": value.to_sat(),
                    "height": height,
                    "confirmations": confirmations,
                    "required": required,
                }),
            };

            json!({
                "address": address.to_string(),
                "outpoint": outpoint.to_string(),
                "progress": progress,
            })
        })
        .collect::<Vec<Value>>();

    Ok(Json(json!({
        "deposits": deposits,
        "mempool_visibility": format!("{:?}", progress.mempool_visibility),
    })))
}

async fn operation_state(
    state: &AppState,
    wallet: &WalletClientModule,
    operation_id: OperationId,
    meta: &WalletOperationMeta,
) -> Value {
    if let Some(final_state) = state.final_operations.lock().await.get(&operation_id) {
        return final_state.clone();
    }

    let final_state = match meta {
        WalletOperationMeta::Send(..) => {
            match timeout(
                Duration::from_millis(300),
                wallet.await_final_send_operation_state(operation_id),
            )
            .await
            {
                Ok(Ok(FinalSendOperationState::Success(txid))) => {
                    json!({ "state": "success", "bitcoin_txid": txid.to_string() })
                }
                Ok(Ok(FinalSendOperationState::Aborted)) => json!({ "state": "aborted" }),
                Ok(Ok(FinalSendOperationState::Failure)) => json!({ "state": "failure" }),
                Ok(Err(..)) | Err(..) => return json!({ "state": "pending" }),
            }
        }
        WalletOperationMeta::Receive(..) => {
            match timeout(
                Duration::from_millis(300),
                wallet.await_final_receive_operation_state(operation_id),
            )
            .await
            {
                Ok(Ok(FinalReceiveOperationState::Success)) => json!({ "state": "success" }),
                Ok(Ok(FinalReceiveOperationState::Aborted)) => json!({ "state": "aborted" }),
                Ok(Err(..)) | Err(..) => return json!({ "state": "pending" }),
            }
        }
    };

    state
        .final_operations
        .lock()
        .await
        .insert(operation_id, final_state.clone());

    final_state
}

/// The wallet operations of this client: every claim of a deposit and every
/// withdrawal, newest first.
pub async fn operations(State(state): State<Arc<AppState>>) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let entries = client
        .operation_log()
        .paginate_operations_rev(200, None)
        .await;

    // Claims are matched to the federation transaction spending the deposit.
    let claims = inspect::deposit_spends(&state, &client).await;

    let mut operations = Vec::new();

    for (key, entry) in entries {
        if entry.operation_module_kind() != fedimint_walletv2_common::KIND.as_str() {
            continue;
        }

        let Ok(meta) = entry.try_meta::<WalletOperationMeta>() else {
            continue;
        };

        let mut operation = operation_state(&state, &wallet, key.operation_id, &meta).await;

        let object = operation.as_object_mut().expect("State is an object");

        object.insert(
            "operation_id".into(),
            json!(key.operation_id.fmt_full().to_string()),
        );

        object.insert(
            "created".into(),
            json!(
                key.creation_time
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |duration| duration.as_secs())
            ),
        );

        match meta {
            WalletOperationMeta::Send(send) => {
                let amount = fedimint_core::Amount::from_sats((send.value + send.fee).to_sat());

                object.insert("kind".into(), json!("send"));
                object.insert(
                    "address".into(),
                    json!(send.address.assume_checked().to_string()),
                );
                object.insert("value_sat".into(), json!(send.value.to_sat()));
                object.insert("fee_sat".into(), json!(send.fee.to_sat()));
                object.insert(
                    "module_fee_msat".into(),
                    json!(wallet.config().fee_consensus.fee(amount).msats),
                );
                object.insert(
                    "fedimint_txid".into(),
                    json!(send.change_outpoint_range.txid().to_string()),
                );
            }
            WalletOperationMeta::Receive(receive) => {
                let amount = fedimint_core::Amount::from_sats(
                    receive
                        .value
                        .checked_sub(receive.fee)
                        .unwrap_or_default()
                        .to_sat(),
                );

                let bitcoin_txid = receive.outpoint.and_then(|outpoint| claims.get(&outpoint));

                object.insert("kind".into(), json!("receive"));
                object.insert(
                    "address".into(),
                    json!(
                        receive
                            .address
                            .map(|address| address.assume_checked().to_string())
                    ),
                );
                object.insert(
                    "outpoint".into(),
                    json!(receive.outpoint.map(|o| o.to_string())),
                );
                object.insert("value_sat".into(), json!(receive.value.to_sat()));
                object.insert("fee_sat".into(), json!(receive.fee.to_sat()));
                object.insert(
                    "module_fee_msat".into(),
                    json!(wallet.config().fee_consensus.fee(amount).msats),
                );
                object.insert(
                    "fedimint_txid".into(),
                    json!(receive.change_outpoint_range.txid().to_string()),
                );
                object.insert(
                    "bitcoin_txid".into(),
                    json!(bitcoin_txid.map(ToString::to_string)),
                );
            }
        }

        operations.push(operation);
    }

    Ok(Json(json!({ "operations": operations })))
}

#[derive(Deserialize)]
pub struct WithdrawRequest {
    address: Address<NetworkUnchecked>,
    amount_sat: u64,
    /// The on-chain fee from a previous quote. Fetched fresh if omitted.
    fee_sat: Option<u64>,
}

/// What a withdrawal would cost and the wallet output the client would
/// submit for it, without submitting anything.
pub async fn withdraw_quote(
    State(state): State<Arc<AppState>>,
    Json(request): Json<WithdrawRequest>,
) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let address = request
        .address
        .require_network(wallet.get_network())
        .map_err(|error| AppError::bad_request(error.to_string()))?;

    let destination = StandardScript::from_address(&address)
        .ok_or_else(|| AppError::bad_request("The federation cannot pay this kind of address"))?;

    let value = bitcoin::Amount::from_sat(request.amount_sat);

    let fee = wallet
        .send_fee()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;

    let federation_fee = wallet
        .send_fee_quote(Account::primary(), value + fee)
        .await
        .map(|quote| format!("{:?}", quote.total()))
        .map_err(|error| error.to_string());

    let balance = client.get_balance_for_btc(Account::primary()).await?;

    let output = WalletOutputV0 {
        destination,
        value,
        fee,
    };

    Ok(Json(json!({
        "value_sat": value.to_sat(),
        "fee_sat": fee.to_sat(),
        "dust_limit_sat": wallet.config().dust_limit.to_sat(),
        "balance_msat": balance.msats,
        "federation_fee": federation_fee.as_ref().ok(),
        "federation_fee_error": federation_fee.as_ref().err(),
        "wallet_output": output,
        "wallet_output_hex": output.consensus_encode_to_hex(),
        "destination_script_pubkey": address.script_pubkey().to_hex_string(),
    })))
}

pub async fn withdraw(
    State(state): State<Arc<AppState>>,
    Json(request): Json<WithdrawRequest>,
) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let operation_id = wallet
        .send(
            Account::primary(),
            request.address,
            bitcoin::Amount::from_sat(request.amount_sat),
            request.fee_sat.map(bitcoin::Amount::from_sat),
            Value::Null,
        )
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;

    let fedimint_txid = match client.operation_log().get_operation(operation_id).await {
        Some(entry) => match entry.try_meta::<WalletOperationMeta>() {
            Ok(WalletOperationMeta::Send(send)) => Some(send.change_outpoint_range.txid()),
            _ => None,
        },
        None => None,
    };

    Ok(Json(json!({
        "operation_id": operation_id.fmt_full().to_string(),
        "fedimint_txid": fedimint_txid.map(|txid| txid.to_string()),
    })))
}

fn dev_node(state: &AppState) -> Result<&Bitcoind, AppError> {
    state
        .bitcoind
        .as_ref()
        .ok_or_else(|| AppError::bad_request("No bitcoind RPC URL is configured"))
}

pub async fn dev_info(State(state): State<Arc<AppState>>) -> AppResult {
    let node = dev_node(&state)?;

    let chain = node.call("getblockchaininfo", json!([])).await?;

    let deployments = node.call("getdeploymentinfo", json!([])).await?;

    let balance = node.call("getbalance", json!([])).await?;

    let mempool = node.call("getmempoolinfo", json!([])).await?;

    let network = node.call("getnetworkinfo", json!([])).await?;

    let deployment = |name: &str| {
        deployments
            .get("deployments")
            .and_then(|deployments| deployments.get(name))
            .cloned()
    };

    Ok(Json(json!({
        "chain": chain.get("chain"),
        "blocks": chain.get("blocks"),
        "best_block_hash": chain.get("bestblockhash"),
        "node_version": network.get("subversion"),
        "wallet_balance_btc": balance,
        "mempool_size": mempool.get("size"),
        "p2mr": deployment("p2mr"),
        "hashcover": deployment("hashcover"),
    })))
}

#[derive(Deserialize)]
pub struct MineRequest {
    blocks: u64,
}

pub async fn dev_mine(
    State(state): State<Arc<AppState>>,
    Json(request): Json<MineRequest>,
) -> AppResult {
    let node = dev_node(&state)?;

    if !(1..=1000).contains(&request.blocks) {
        return Err(AppError::bad_request("Mine between 1 and 1000 blocks"));
    }

    let address = node.call("getnewaddress", json!([])).await?;

    let hashes = node
        .call("generatetoaddress", json!([request.blocks, address]))
        .await?;

    let blocks = node.call("getblockcount", json!([])).await?;

    Ok(Json(json!({
        "mined": hashes.as_array().map_or(0, Vec::len),
        "blocks": blocks,
    })))
}

#[derive(Deserialize)]
pub struct SendRequest {
    address: String,
    amount_btc: f64,
}

pub async fn dev_send(
    State(state): State<Arc<AppState>>,
    Json(request): Json<SendRequest>,
) -> AppResult {
    let node = dev_node(&state)?;

    let txid = node
        .call(
            "sendtoaddress",
            json!([request.address, request.amount_btc]),
        )
        .await
        .map_err(|error| AppError::bad_request(format!("{error:#}")))?;

    Ok(Json(json!({ "txid": txid })))
}
