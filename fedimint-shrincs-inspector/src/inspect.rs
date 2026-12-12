//! The read-only, federation-wide side of the API: configuration, key
//! epochs, the federation's bitcoin transactions and the request log.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::taproot::LeafVersion;
use bitcoin::{Address, OutPoint, TapLeafHash, Txid};
use fedimint_client::ClientHandleArc;
use fedimint_core::{NumPeers, NumPeersExt, PeerId};
use fedimint_walletv2_client::WalletClientModule;
use fedimint_walletv2_common::shrincs::{
    CONTEXT, KeySet, STATELESS_SIGNATURE_SIZE, ShrincsPublicKey, ShrincsTxInfo, ShrincsTxInputInfo,
    ShrincsTxStatus,
};
use fedimint_walletv2_common::{BLOCK_COUNT_VOTE_DELAY, CONFIRMATION_FINALITY_DELAY, TxInfo};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::script::disassemble;
use crate::{AppError, AppResult, AppState};

/// The number of signatures a script with this many keys requires.
pub fn threshold(keys: usize) -> usize {
    NumPeers::from(keys).threshold()
}

pub async fn config(State(state): State<Arc<AppState>>) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let config = wallet.config();

    let global = client.config().await.global;

    let guardians = global
        .api_endpoints
        .iter()
        .map(|(peer, endpoint)| {
            json!({
                "peer": peer,
                "name": endpoint.name,
                "url": endpoint.url.to_string(),
            })
        })
        .collect::<Vec<Value>>();

    let peers = config.bitcoin_pks.to_num_peers();

    let shrincs = config.descriptor.shrincs().map(|shrincs| {
        json!({
            "tree_depth": shrincs.tree_depth,
            "signatures_per_epoch": shrincs.capacity(),
            "rotation_threshold": shrincs.rotation_threshold(),
            "stateful_signature_size": shrincs.stateful_signature_size(),
            "stateless_signature_size": STATELESS_SIGNATURE_SIZE,
            "config_key_epochs": shrincs.key_sets.len(),
            "sighash_key_version": fedimint_walletv2_common::shrincs::KEY_VERSION,
            "signing_context": String::from_utf8_lossy(CONTEXT),
            "op_checkshrincs": fedimint_walletv2_common::shrincs::OP_CHECKSHRINCS,
            "op_checkshrincsadd": fedimint_walletv2_common::shrincs::OP_CHECKSHRINCSADD,
        })
    });

    Ok(Json(json!({
        "federation_id": client.federation_id().to_string(),
        "federation_name": global.federation_name(),
        "guardians": guardians,
        "descriptor": if shrincs.is_some() { "shrincs" } else { "wsh" },
        "network": config.network.to_string(),
        "guardian_count": peers.total(),
        "threshold": peers.threshold(),
        "shrincs": shrincs,
        "send_tx_vbytes": config.send_tx_vbytes,
        "receive_tx_vbytes": config.receive_tx_vbytes,
        "feerate_base": config.feerate_base,
        "dust_limit_sat": config.dust_limit.to_sat(),
        "fee_consensus": config.fee_consensus,
        "confirmation_finality_delay": CONFIRMATION_FINALITY_DELAY,
        "block_count_vote_delay": BLOCK_COUNT_VOTE_DELAY,
        "raw": config,
    })))
}

/// The federation's key epochs along with how many of their one-time keys
/// are used up.
pub async fn epochs(State(state): State<Arc<AppState>>) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let Some(shrincs) = wallet.config().descriptor.shrincs() else {
        return Err(AppError::bad_request(
            "The federation wallet is not secured by SHRINCS",
        ));
    };

    let (key_sets, usage) =
        tokio::try_join!(wallet.shrincs_key_sets(), wallet.shrincs_leaf_usage())?;

    let send_fee = wallet.send_fee().await.ok();

    let mut epochs = Vec::new();

    for (epoch, key_set) in &key_sets.key_sets {
        let assigned = usage.assigned.get(epoch).copied().unwrap_or(0);

        let receive_fee = wallet.shrincs_receive_fee(*epoch).await.ok().flatten();

        let role = match epoch.cmp(&key_sets.active_epoch) {
            std::cmp::Ordering::Less => "retired",
            std::cmp::Ordering::Equal => "active",
            std::cmp::Ordering::Greater => "next",
        };

        epochs.push(json!({
            "epoch": epoch,
            "role": role,
            "source": if usize::try_from(*epoch).is_ok_and(|epoch| epoch < shrincs.key_sets.len()) {
                "config"
            } else {
                "consensus"
            },
            "key_set": key_set,
            "assigned": assigned,
            "capacity": shrincs.capacity(),
            "rotation_threshold": shrincs.rotation_threshold(),
            "until_rotation": shrincs.rotation_threshold().saturating_sub(assigned),
            "until_exhaustion": shrincs.capacity().saturating_sub(assigned),
            "exhausted": shrincs.capacity() <= assigned,
            "holds_federation_utxo": usage.wallet_epoch == Some(*epoch),
            "receive_fee_sat": receive_fee.map(bitcoin::Amount::to_sat),
        }));
    }

    Ok(Json(json!({
        "active_epoch": key_sets.active_epoch,
        "wallet_epoch": usage.wallet_epoch,
        "tree_depth": shrincs.tree_depth,
        "send_fee_sat": send_fee.map(bitcoin::Amount::to_sat),
        "epochs": epochs,
    })))
}

/// The federation's transaction chain with the signing details of every
/// transaction, oldest first. Transactions that are final are served from
/// memory, the others are fetched again.
async fn tx_chain(
    state: &AppState,
    client: &ClientHandleArc,
) -> anyhow::Result<Vec<(TxInfo, Option<ShrincsTxInfo>)>> {
    let wallet = client.get_first_module::<WalletClientModule>()?;

    let chain = wallet.tx_chain().await?;

    let mut txs = Vec::new();

    for info in chain {
        let cached = state.final_txs.lock().await.get(&info.txid).cloned();

        let details = match cached {
            Some(details) => Some(details),
            None => {
                let details = wallet.shrincs_tx_info(info.txid).await?;

                if let Some(details) = &details
                    && details.status == ShrincsTxStatus::Final
                {
                    state
                        .final_txs
                        .lock()
                        .await
                        .insert(info.txid, details.clone());
                }

                details
            }
        };

        txs.push((info, details));
    }

    Ok(txs)
}

/// The federation transaction spending each deposit, by the deposit's
/// outpoint. A deposit is always the second input of its claim.
pub async fn deposit_spends(
    state: &AppState,
    client: &ClientHandleArc,
) -> BTreeMap<OutPoint, Txid> {
    tx_chain(state, client)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(info, details)| {
            let deposit = details?.tx.input.get(1)?.previous_output;

            Some((deposit, info.txid))
        })
        .collect()
}

fn status_name(status: ShrincsTxStatus) -> &'static str {
    match status {
        ShrincsTxStatus::Unsigned => "unsigned",
        ShrincsTxStatus::Signed => "signed",
        ShrincsTxStatus::Final => "final",
    }
}

pub async fn txs(State(state): State<Arc<AppState>>) -> AppResult {
    let client = state.client().await?;

    let txs = tx_chain(&state, &client)
        .await?
        .into_iter()
        .map(|(info, details)| {
            let inputs = details.as_ref().map(|details| {
                details
                    .inputs
                    .iter()
                    .map(|input| {
                        json!({
                            "epoch": input.epoch,
                            "leaf": input.leaf,
                            "signatures": input.signatures.len(),
                        })
                    })
                    .collect::<Vec<Value>>()
            });

            json!({
                "index": info.index,
                "txid": info.txid.to_string(),
                "kind": details.as_ref().map(|details| tx_kind(&details.tx)),
                "status": details.as_ref().map(|details| status_name(details.status)),
                "input_sat": info.input.to_sat(),
                "output_sat": info.output.to_sat(),
                "fee_sat": info.fee.to_sat(),
                "vbytes": info.vbytes,
                "created": info.created,
                "inputs": inputs,
            })
        })
        .collect::<Vec<Value>>();

    Ok(Json(json!({ "txs": txs })))
}

/// A federation transaction either merges a deposit into the federation's
/// output or pays a destination from it.
fn tx_kind(tx: &bitcoin::Transaction) -> &'static str {
    if tx.input.len() == 2 {
        "receive"
    } else {
        "send"
    }
}

/// A guardian's signature for an input, decoded and checked the way the
/// other guardians check it.
fn signature_view(
    peer: PeerId,
    pk: &ShrincsPublicKey,
    input: &ShrincsTxInputInfo,
    tree_depth: u8,
) -> Value {
    let Some(signature) = input.signatures.get(&peer) else {
        return json!({ "peer": peer, "present": false });
    };

    let (kind, leaf_index, leaf_depth) = match bdk_shrincs::signature_kind(&signature.0) {
        Some(bdk_shrincs::SignatureKind::Stateless) => ("stateless", None, None),
        Some(bdk_shrincs::SignatureKind::Stateful {
            leaf_height,
            leaf_index,
        }) => (
            "stateful",
            Some(leaf_index),
            Some(bdk_shrincs::FXMSS_HEIGHT - leaf_height),
        ),
        None => ("malformed", None, None),
    };

    let valid = bdk_shrincs::verify(
        input.sighash.as_byte_array(),
        &signature.0,
        CONTEXT,
        &bdk_shrincs::PublicKey::from_bytes(pk.0),
    );

    // The rule of the federation's consensus: stateful at exactly the
    // assigned leaf of a tree of the configured depth, or stateless if no
    // leaf was assigned.
    let matches_assignment = match input.leaf {
        Some(leaf) => leaf_index == Some(leaf) && leaf_depth == Some(tree_depth),
        None => kind == "stateless",
    };

    json!({
        "peer": peer,
        "present": true,
        "kind": kind,
        "leaf_index": leaf_index,
        "leaf_depth": leaf_depth,
        "size": signature.0.len(),
        "hex": signature.0.to_lower_hex_string(),
        "valid": valid,
        "matches_assignment": matches_assignment,
    })
}

fn input_view(
    index: usize,
    tx: &bitcoin::Transaction,
    input: &ShrincsTxInputInfo,
    key_set: Option<&KeySet>,
    tree_depth: u8,
    signed: bool,
) -> Value {
    let role = match (tx.input.len(), index) {
        (2, 1) => "deposit",
        _ => "federation utxo",
    };

    let signatures = key_set.map(|key_set| {
        key_set
            .iter()
            .map(|(peer, pk)| signature_view(*peer, pk, input, tree_depth))
            .collect::<Vec<Value>>()
    });

    // The witness holds one element per key in reverse key order, then the
    // leaf script and the control block.
    let witness = signed.then(|| {
        let items = tx.input[index].witness.iter().collect::<Vec<&[u8]>>();

        let keys = items.len().saturating_sub(2);

        items
            .iter()
            .enumerate()
            .map(|(position, item)| {
                let role = if position < keys {
                    let signer = key_set.and_then(|key_set| key_set.keys().rev().nth(position));

                    match (signer, item.is_empty()) {
                        (Some(peer), false) => format!("signature of guardian {peer}"),
                        (Some(peer), true) => format!("empty: guardian {peer} did not sign"),
                        (None, _) => "signature".to_owned(),
                    }
                } else if position == keys {
                    "leaf script".to_owned()
                } else {
                    "control block".to_owned()
                };

                json!({
                    "position": position,
                    "role": role,
                    "size": item.len(),
                    "hex": item.to_lower_hex_string(),
                })
            })
            .collect::<Vec<Value>>()
    });

    json!({
        "index": index,
        "role": role,
        "previous_output": tx.input[index].previous_output.to_string(),
        "sequence": tx.input[index].sequence.0,
        "value_sat": input.value.to_sat(),
        "epoch": input.epoch,
        "leaf": input.leaf,
        "tweak": input.tweak.to_string(),
        "script_pubkey": input.script_pubkey.to_hex_string(),
        "leaf_script": input.leaf_script.to_hex_string(),
        "leaf_script_asm": disassemble(&input.leaf_script),
        "leaf_hash": TapLeafHash::from_script(&input.leaf_script, LeafVersion::TapScript)
            .to_string(),
        "sighash": input.sighash.to_string(),
        "key_set": key_set,
        "signatures": signatures,
        "witness": witness,
    })
}

/// What the dev node knows about a transaction.
async fn node_view(state: &AppState, txid: Txid, raw: &str, signed: bool) -> Option<Value> {
    let node = state.bitcoind.as_ref()?;

    match node
        .call("getrawtransaction", json!([txid.to_string(), true]))
        .await
    {
        Ok(tx) => Some(json!({
            "known": true,
            "confirmations": tx.get("confirmations").and_then(Value::as_u64).unwrap_or(0),
            "block_hash": tx.get("blockhash"),
        })),
        Err(error) if signed => {
            // Not in the mempool and not mined: ask the node why it would
            // refuse the transaction.
            let verdict = node
                .call("testmempoolaccept", json!([[raw]]))
                .await
                .map_err(|error| format!("{error:#}"));

            Some(json!({
                "known": false,
                "error": format!("{error:#}"),
                "testmempoolaccept": verdict.as_ref().ok(),
                "testmempoolaccept_error": verdict.as_ref().err(),
            }))
        }
        Err(error) => Some(json!({ "known": false, "error": format!("{error:#}") })),
    }
}

pub async fn tx(State(state): State<Arc<AppState>>, Path(txid): Path<Txid>) -> AppResult {
    let client = state.client().await?;

    let wallet = client.get_first_module::<WalletClientModule>()?;

    let Some(shrincs) = wallet.config().descriptor.shrincs() else {
        return Err(AppError::bad_request(
            "The federation wallet is not secured by SHRINCS",
        ));
    };

    let cached = state.final_txs.lock().await.get(&txid).cloned();

    let details = match cached {
        Some(details) => details,
        None => wallet.shrincs_tx_info(txid).await?.ok_or_else(|| {
            AppError::new(StatusCode::NOT_FOUND, "Not a transaction of the federation")
        })?,
    };

    let info = wallet
        .tx_chain()
        .await?
        .into_iter()
        .find(|info| info.txid == txid);

    let key_sets = wallet.shrincs_key_sets().await?.key_sets;

    let signed = details.status != ShrincsTxStatus::Unsigned;

    let tx = &details.tx;

    let raw = serialize_hex(tx);

    let inputs = details
        .inputs
        .iter()
        .enumerate()
        .map(|(index, input)| {
            input_view(
                index,
                tx,
                input,
                key_sets.get(&input.epoch),
                shrincs.tree_depth,
                signed,
            )
        })
        .collect::<Vec<Value>>();

    let outputs = tx
        .output
        .iter()
        .enumerate()
        .map(|(index, output)| {
            json!({
                "index": index,
                // The federation's change is always the first output.
                "role": if index == 0 { "federation utxo" } else { "destination" },
                "value_sat": output.value.to_sat(),
                "script_pubkey": output.script_pubkey.to_hex_string(),
                "address": Address::from_script(&output.script_pubkey, wallet.get_network())
                    .ok()
                    .map(|address| address.to_string()),
            })
        })
        .collect::<Vec<Value>>();

    let vsize = tx.vsize() as u64;

    Ok(Json(json!({
        "txid": txid.to_string(),
        "wtxid": tx.compute_wtxid().to_string(),
        "index": info.as_ref().map(|info| info.index),
        "created": info.as_ref().map(|info| info.created),
        "kind": tx_kind(tx),
        "status": status_name(details.status),
        "version": tx.version.0,
        "lock_time": tx.lock_time.to_consensus_u32(),
        "inputs": inputs,
        "outputs": outputs,
        "fee_sat": details.fee.to_sat(),
        // The size the fee was paid for, computed when the transaction was
        // created and before any signature existed.
        "estimated_vbytes": details.vbytes,
        "estimated_feerate": details.fee.to_sat() as f64 / details.vbytes as f64,
        // Only meaningful once the witnesses are filled in.
        "actual_vbytes": signed.then_some(vsize),
        "actual_weight": signed.then(|| tx.weight().to_wu()),
        "actual_size": signed.then(|| tx.total_size()),
        "actual_feerate": signed.then(|| details.fee.to_sat() as f64 / vsize as f64),
        "raw": raw,
        "node": node_view(&state, txid, &raw, signed).await,
    })))
}

#[derive(Deserialize)]
pub struct LogQuery {
    after: Option<u64>,
    limit: Option<usize>,
}

pub async fn log(State(state): State<Arc<AppState>>, Query(query): Query<LogQuery>) -> AppResult {
    let (entries, next) = state
        .api_log
        .since(query.after, query.limit.unwrap_or(400).min(4000));

    Ok(Json(json!({ "entries": entries, "next": next })))
}
