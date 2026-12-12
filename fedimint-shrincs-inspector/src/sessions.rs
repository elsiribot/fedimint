//! An index of the federation's consensus sessions: the fedimint
//! transactions the guardians accepted and the consensus items of the wallet
//! module (block count votes, feerate votes, signature shares and keys).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use fedimint_client::ClientHandleArc;
use fedimint_core::TransactionId;
use fedimint_core::encoding::Encodable;
use fedimint_core::session_outcome::{AcceptedItem, SessionStatus};
use fedimint_core::transaction::Transaction;
use fedimint_walletv2_common::shrincs::{CLAIM_CONTEXT, claim_message, claim_tweak};
use fedimint_walletv2_common::{WalletConsensusItem, WalletInput, WalletOutput};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{AppError, AppResult, AppState};

#[derive(Default)]
pub struct SessionIndex {
    /// The first session that is not known to be complete.
    next: u64,
    /// The items of every complete session that has any.
    complete: BTreeMap<u64, Vec<Value>>,
    /// The items accepted so far in the session in progress.
    pending: Vec<Value>,
    /// Accepted fedimint transactions by id.
    transactions: BTreeMap<TransactionId, Value>,
}

fn signature_summary(signature: &[u8]) -> Value {
    match bdk_shrincs::signature_kind(signature) {
        Some(bdk_shrincs::SignatureKind::Stateless) => json!({
            "kind": "stateless",
            "size": signature.len(),
        }),
        Some(bdk_shrincs::SignatureKind::Stateful { leaf_index, .. }) => json!({
            "kind": "stateful",
            "leaf_index": leaf_index,
            "size": signature.len(),
        }),
        None => json!({ "kind": "malformed", "size": signature.len() }),
    }
}

fn wallet_item_view(item: &WalletConsensusItem) -> Value {
    match item {
        WalletConsensusItem::BlockCount(count) => json!({ "type": "BlockCount", "count": count }),
        WalletConsensusItem::Feerate(feerate) => {
            json!({ "type": "Feerate", "sat_per_kvb": feerate })
        }
        WalletConsensusItem::Signatures(txid, signatures) => json!({
            "type": "Signatures",
            "txid": txid.to_string(),
            "signatures": signatures.len(),
        }),
        WalletConsensusItem::ShrincsSignatures(txid, signatures) => json!({
            "type": "ShrincsSignatures",
            "txid": txid.to_string(),
            "signatures": signatures
                .iter()
                .map(|signature| signature_summary(signature))
                .collect::<Vec<Value>>(),
        }),
        WalletConsensusItem::ShrincsKey(epoch, pk) => json!({
            "type": "ShrincsKey",
            "epoch": epoch,
            "public_key": pk.to_string(),
        }),
        WalletConsensusItem::Default { variant, .. } => {
            json!({ "type": "Unknown", "variant": variant })
        }
    }
}

/// A wallet input in a form fit for display. The claim of a deposit to a
/// SHRINCS wallet is checked the way the guardians check it.
fn wallet_input_view(input: &WalletInput) -> Value {
    let WalletInput::V1(claim) = input else {
        return json!({ "version": "other", "input": input });
    };

    let message = claim_message(claim.output_index, claim.fee, &claim.auth_key);

    let valid = bdk_shrincs::verify(
        &message,
        &claim.signature,
        CLAIM_CONTEXT,
        &bdk_shrincs::PublicKey::from_bytes(claim.claim_pk.0),
    );

    json!({
        "version": "V1",
        "output_index": claim.output_index,
        "fee_sat": claim.fee.to_sat(),
        "claim_public_key": claim.claim_pk,
        "grind": claim.grind,
        // The value the claimed output's script has to push first.
        "claim_tweak": claim_tweak(&claim.claim_pk, claim.grind).to_string(),
        "auth_key": claim.auth_key.to_string(),
        "claim_message": bitcoin::hex::DisplayHex::to_lower_hex_string(&message[..]),
        "signing_context": String::from_utf8_lossy(CLAIM_CONTEXT),
        "signature": bitcoin::hex::DisplayHex::to_lower_hex_string(&claim.signature[..]),
        "signature_summary": signature_summary(&claim.signature),
        "signature_valid": valid,
    })
}

/// A fedimint transaction as the guardians received it.
fn transaction_view(tx: &Transaction) -> Value {
    let inputs = tx
        .inputs
        .iter()
        .map(|input| {
            json!({
                "module": input.module_instance_id(),
                "kind": input.module_kind().map(|kind| kind.to_string()),
                "display": input.to_string(),
                "wallet": input
                    .as_any()
                    .downcast_ref::<WalletInput>()
                    .map(wallet_input_view),
            })
        })
        .collect::<Vec<Value>>();

    let outputs = tx
        .outputs
        .iter()
        .map(|output| {
            json!({
                "module": output.module_instance_id(),
                "kind": output.module_kind().map(|kind| kind.to_string()),
                "display": output.to_string(),
                "wallet": output.as_any().downcast_ref::<WalletOutput>(),
            })
        })
        .collect::<Vec<Value>>();

    let raw = tx.consensus_encode_to_hex();

    json!({
        "txid": tx.tx_hash().to_string(),
        "inputs": inputs,
        "outputs": outputs,
        "nonce": bitcoin::hex::DisplayHex::to_lower_hex_string(&tx.nonce[..]),
        "signatures": format!("{:?}", tx.signatures),
        "size": raw.len() / 2,
        "raw": raw,
    })
}

impl SessionIndex {
    fn item_views(&mut self, session: u64, items: &[AcceptedItem]) -> Vec<Value> {
        items
            .iter()
            .enumerate()
            .map(|(index, accepted)| {
                let item = match &accepted.item {
                    fedimint_core::session_outcome::ConsensusItem::Transaction(tx) => {
                        let mut view = transaction_view(tx);

                        view.as_object_mut()
                            .expect("The view is an object")
                            .insert("session".into(), json!(session));

                        self.transactions.insert(tx.tx_hash(), view);

                        json!({
                            "type": "Transaction",
                            "txid": tx.tx_hash().to_string(),
                            "inputs": tx.inputs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                            "outputs": tx.outputs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        })
                    }
                    fedimint_core::session_outcome::ConsensusItem::Module(item) => {
                        match item.as_any().downcast_ref::<WalletConsensusItem>() {
                            Some(item) => json!({
                                "type": "Module",
                                "module": "walletv2",
                                "item": wallet_item_view(item),
                            }),
                            None => json!({
                                "type": "Module",
                                "module": item.module_kind().map(|kind| kind.to_string()),
                                "display": item.to_string(),
                            }),
                        }
                    }
                    fedimint_core::session_outcome::ConsensusItem::Default { variant, .. } => {
                        json!({ "type": "Unknown", "variant": variant })
                    }
                };

                json!({ "index": index, "peer": accepted.peer, "item": item })
            })
            .collect()
    }

    /// Fetch every session completed since the last call and the items of
    /// the session in progress.
    async fn sync(&mut self, client: &ClientHandleArc) -> anyhow::Result<()> {
        let api = client.api();

        let core_api_version = client.core_api_version().await;

        let config = client.config().await;

        let broadcast_public_keys = config.global.broadcast_public_keys.as_ref();

        loop {
            let status = api
                .get_session_status(
                    self.next,
                    client.decoders(),
                    core_api_version,
                    broadcast_public_keys,
                )
                .await?;

            match status {
                SessionStatus::Complete(outcome) => {
                    let items = self.item_views(self.next, &outcome.items);

                    if !items.is_empty() {
                        self.complete.insert(self.next, items);
                    }

                    self.next += 1;
                }
                SessionStatus::Pending(items) => {
                    self.pending = self.item_views(self.next, &items);

                    return Ok(());
                }
                SessionStatus::Initial => {
                    self.pending = Vec::new();

                    return Ok(());
                }
            }
        }
    }
}

#[derive(Deserialize)]
pub struct SessionsQuery {
    /// How many of the most recent sessions with items to return.
    limit: Option<usize>,
}

pub async fn sessions(
    State(state): State<Arc<AppState>>,
    Query(query): Query<SessionsQuery>,
) -> AppResult {
    let client = state.client().await?;

    let mut index = state.sessions.lock().await;

    index.sync(&client).await?;

    let mut sessions = vec![json!({
        "session": index.next,
        "complete": false,
        "items": index.pending,
    })];

    sessions.extend(
        index
            .complete
            .iter()
            .rev()
            .take(query.limit.unwrap_or(30))
            .map(|(session, items)| {
                json!({
                    "session": session,
                    "complete": true,
                    "items": items,
                })
            }),
    );

    Ok(Json(json!({ "sessions": sessions })))
}

/// A fedimint transaction accepted by the guardians. A transaction that was
/// just submitted shows up once it is ordered, within a few seconds.
pub async fn fedimint_tx(
    State(state): State<Arc<AppState>>,
    Path(txid): Path<TransactionId>,
) -> AppResult {
    let client = state.client().await?;

    let mut index = state.sessions.lock().await;

    if !index.transactions.contains_key(&txid) {
        index.sync(&client).await?;
    }

    index
        .transactions
        .get(&txid)
        .cloned()
        .map(Json)
        .ok_or_else(|| {
            AppError::new(
                StatusCode::NOT_FOUND,
                "The guardians have not accepted this transaction (yet)",
            )
        })
}
