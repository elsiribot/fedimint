//! Consensus logic of a federation wallet secured by SHRINCS hash-based
//! signatures.
//!
//! A SHRINCS key issues compact signatures from a tree of one-time keys, and
//! signing two different messages with the same one-time key reveals enough
//! to forge. The state that prevents this lives entirely in consensus: when
//! a bitcoin transaction is created, consensus assigns each of its inputs the
//! next unused leaf of the key epoch its script commits to, and every
//! guardian signs that input with that leaf of its own tree. A guardian
//! replaying consensus therefore derives the same leaf for the same message.
//!
//! Keys are rotated in epochs. Once half of an epoch's leaves are assigned
//! the federation starts using the next epoch's keys for its change outputs
//! and clients start using them for new deposit addresses. The remaining
//! half is a buffer for deposits still arriving at the old addresses; once it
//! is used up as well, those inputs are signed with the much larger stateless
//! signatures, which need no state at all.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use bdk_shrincs::{FXMSS_HEIGHT, SignatureKind};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256, sha512};
use bitcoin::{Amount, ScriptBuf, TapSighash, TxOut, Txid};
use fedimint_core::db::{DatabaseTransaction, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::util::FmtCompact as _;
use fedimint_core::{NumPeersExt, PeerId};
use fedimint_logging::LOG_MODULE_WALLETV2;
use fedimint_walletv2_common::shrincs::{
    CLAIM_CONTEXT, CONTEXT, KeySet, MAX_TREE_DEPTH, STATELESS_SIGNATURE_SIZE, ShrincsDescriptor,
    ShrincsKeySets, ShrincsLeafUsage, ShrincsPublicKey, ShrincsSeed, ShrincsSignature,
    ShrincsTxInfo, ShrincsTxInputInfo, ShrincsTxStatus, claim_message, leaf_script, script_pubkey,
    sighash, tx_vbytes, witness,
};
use fedimint_walletv2_common::{WalletConsensusItem, WalletInputV1};
use futures::StreamExt;
use serde::Serialize;
use tracing::{debug, info};

use crate::db::{
    ShrincsActiveEpochKey, ShrincsKeyEpochPrefix, ShrincsKeyKey, ShrincsLeafCounterKey,
    ShrincsLeafCounterPrefix, ShrincsSignaturesKey, ShrincsSignaturesTxidPrefix,
    ShrincsSignedTxKey, ShrincsTxKey, ShrincsWalletEpochKey, UnconfirmedTxKey, UnsignedTxKey,
    UnsignedTxPrefix,
};
use crate::envs::FM_WALLETV2_SHRINCS_TREE_DEPTH_ENV;
use crate::{FederationTx, Wallet};

#[cfg(test)]
mod node_tests;
#[cfg(test)]
mod tests;
mod tree;

pub use tree::Signer;

/// How many key epochs the guardians exchange during config generation. With
/// two, clients know the next epoch's keys before the first rotation.
pub const CONFIG_KEY_EPOCHS: u64 = 2;

/// The key epoch and one-time key consensus assigned to a transaction input.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Encodable, Decodable)]
pub struct ShrincsInput {
    /// The key epoch the spent output's script commits to.
    pub epoch: u64,
    /// The leaf of every guardian's tree that signs this input, or `None` if
    /// the epoch is exhausted and the input is signed statelessly.
    pub leaf: Option<u64>,
}

/// The size of a transaction about to be created and the one-time keys that
/// will sign it. Nothing is assigned until the plan is committed.
#[derive(Clone, Debug)]
pub struct TxPlan {
    pub vbytes: u64,
    pub inputs: Vec<ShrincsInput>,
}

/// The tree depth this guardian wants to generate a SHRINCS federation with,
/// if any.
pub fn tree_depth_from_env() -> anyhow::Result<Option<u8>> {
    let Ok(depth) = std::env::var(FM_WALLETV2_SHRINCS_TREE_DEPTH_ENV) else {
        return Ok(None);
    };

    let depth = depth
        .parse::<u8>()
        .context("The SHRINCS tree depth is not a number")?;

    ensure!(
        (1..=MAX_TREE_DEPTH).contains(&depth),
        "The SHRINCS tree depth has to be between 1 and {MAX_TREE_DEPTH}"
    );

    Ok(Some(depth))
}

/// A guardian derives the seed of every epoch's key from one static secret,
/// such that its config backup covers all future epochs.
fn derive_seed(seed: &ShrincsSeed, epoch: u64) -> [u8; bdk_shrincs::SEED_SIZE] {
    let mut engine = HmacEngine::<sha512::Hash>::new(b"fedimint-walletv2-shrincs");

    engine.input(&seed.0);
    engine.input(&epoch.to_be_bytes());

    let hmac = Hmac::<sha512::Hash>::from_engine(engine).to_byte_array();

    hmac[..bdk_shrincs::SEED_SIZE]
        .try_into()
        .expect("The seed is shorter than the hash")
}

/// Derive our key for an epoch along with its tree of one-time keys.
pub fn signer(seed: &ShrincsSeed, epoch: u64, tree_depth: u8) -> Signer {
    Signer::new(&derive_seed(seed, epoch), tree_depth)
}

/// The public keys a guardian contributes to the config.
pub fn config_public_keys(seed: &ShrincsSeed, tree_depth: u8) -> Vec<ShrincsPublicKey> {
    (0..CONFIG_KEY_EPOCHS)
        .map(|epoch| signer(seed, epoch, tree_depth).public_key())
        .collect()
}

/// Assemble the descriptor from the keys every guardian contributed.
pub fn descriptor_from_public_keys(
    tree_depth: u8,
    pks: &BTreeMap<PeerId, Vec<ShrincsPublicKey>>,
) -> anyhow::Result<ShrincsDescriptor> {
    let key_sets = (0..CONFIG_KEY_EPOCHS as usize)
        .map(|epoch| {
            pks.iter()
                .map(|(peer, pks)| {
                    let pk = pks
                        .get(epoch)
                        .context("A guardian did not contribute a key for every epoch")?;

                    Ok((*peer, *pk))
                })
                .collect::<anyhow::Result<KeySet>>()
        })
        .collect::<anyhow::Result<Vec<KeySet>>>()?;

    Ok(ShrincsDescriptor {
        tree_depth,
        key_sets,
    })
}

impl Wallet {
    pub(crate) fn shrincs(&self) -> Option<&ShrincsDescriptor> {
        self.cfg.consensus.descriptor.shrincs()
    }

    fn shrincs_expect(&self) -> &ShrincsDescriptor {
        self.shrincs()
            .expect("The federation wallet is secured by SHRINCS")
    }

    /// The guardians' keys of an epoch, once all of them are known.
    pub(crate) async fn shrincs_key_set(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        epoch: u64,
    ) -> Option<KeySet> {
        let shrincs = self.shrincs_expect();

        if let Some(key_set) = usize::try_from(epoch)
            .ok()
            .and_then(|epoch| shrincs.key_sets.get(epoch))
        {
            return Some(key_set.clone());
        }

        let key_set = dbtx
            .find_by_prefix(&ShrincsKeyEpochPrefix(epoch))
            .await
            .map(|(key, pk)| (key.1, pk))
            .collect::<KeySet>()
            .await;

        (key_set.len() == self.cfg.consensus.bitcoin_pks.len()).then_some(key_set)
    }

    /// The epoch whose keys new change outputs and deposit addresses commit
    /// to.
    pub(crate) async fn shrincs_active_epoch(&self, dbtx: &mut DatabaseTransaction<'_>) -> u64 {
        dbtx.get_value(&ShrincsActiveEpochKey).await.unwrap_or(0)
    }

    pub(crate) async fn shrincs_key_sets(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
    ) -> ShrincsKeySets {
        let mut key_sets = BTreeMap::new();

        if self.shrincs().is_none() {
            return ShrincsKeySets::default();
        }

        // Key sets complete in order since guardians only ever publish keys for
        // the epoch following the active one.
        for epoch in 0.. {
            match self.shrincs_key_set(dbtx, epoch).await {
                Some(key_set) => key_sets.insert(epoch, key_set),
                None => break,
            };
        }

        ShrincsKeySets {
            active_epoch: self.shrincs_active_epoch(dbtx).await,
            key_sets,
        }
    }

    pub(crate) async fn shrincs_script_pubkey(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        epoch: u64,
        tweak: &sha256::Hash,
    ) -> ScriptBuf {
        let key_set = self
            .shrincs_key_set(dbtx, epoch)
            .await
            .expect("Outputs are only created for complete key sets");

        script_pubkey(&key_set, tweak)
    }

    /// The epoch whose keys together with the tweak yield the script, if any.
    pub(crate) async fn shrincs_script_epoch(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        script: &ScriptBuf,
        tweak: &sha256::Hash,
    ) -> Option<u64> {
        for epoch in 0.. {
            let key_set = self.shrincs_key_set(dbtx, epoch).await?;

            if script_pubkey(&key_set, tweak) == *script {
                return Some(epoch);
            }
        }

        None
    }

    /// Select the one-time keys for inputs spending outputs of the given
    /// epochs, without assigning them yet.
    async fn shrincs_plan(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        epochs: &[u64],
        outputs: u64,
    ) -> TxPlan {
        let shrincs = self.shrincs_expect();

        let mut counters = BTreeMap::new();

        let mut inputs = Vec::new();

        for epoch in epochs {
            if !counters.contains_key(epoch) {
                let counter = dbtx
                    .get_value(&ShrincsLeafCounterKey(*epoch))
                    .await
                    .unwrap_or(0);

                counters.insert(*epoch, counter);
            }

            let counter = counters
                .get_mut(epoch)
                .expect("We just inserted the counter");

            let leaf = (*counter < shrincs.capacity()).then_some(*counter);

            if leaf.is_some() {
                *counter += 1;
            }

            inputs.push(ShrincsInput {
                epoch: *epoch,
                leaf,
            });
        }

        let signature_sizes = inputs
            .iter()
            .map(|input| match input.leaf {
                Some(..) => shrincs.stateful_signature_size(),
                None => STATELESS_SIGNATURE_SIZE,
            })
            .collect::<Vec<usize>>();

        let pks = shrincs
            .key_sets
            .first()
            .expect("The configuration contains the first key epoch");

        TxPlan {
            vbytes: tx_vbytes(pks, &signature_sizes, outputs),
            inputs,
        }
    }

    /// The plan for a transaction spending the federation's output to pay a
    /// destination.
    pub(crate) async fn plan_send(&self, dbtx: &mut DatabaseTransaction<'_>) -> TxPlan {
        if self.shrincs().is_none() {
            return TxPlan {
                vbytes: self.cfg.consensus.send_tx_vbytes,
                inputs: Vec::new(),
            };
        }

        let wallet_epoch = self.shrincs_wallet_epoch(dbtx).await;

        self.shrincs_plan(dbtx, &[wallet_epoch], 2).await
    }

    /// The plan for a transaction merging a deposit, made to an address of the
    /// given epoch, into the federation's output.
    pub(crate) async fn plan_receive(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        deposit_epoch: u64,
    ) -> TxPlan {
        if self.shrincs().is_none() {
            return TxPlan {
                vbytes: self.cfg.consensus.receive_tx_vbytes,
                inputs: Vec::new(),
            };
        }

        let wallet_epoch = self.shrincs_wallet_epoch(dbtx).await;

        self.shrincs_plan(dbtx, &[wallet_epoch, deposit_epoch], 1)
            .await
    }

    /// The epoch the federation's current output commits to. Before the first
    /// deposit this is the epoch its first output will most likely commit to.
    async fn shrincs_wallet_epoch(&self, dbtx: &mut DatabaseTransaction<'_>) -> u64 {
        match dbtx.get_value(&ShrincsWalletEpochKey).await {
            Some(epoch) => epoch,
            None => self.shrincs_active_epoch(dbtx).await,
        }
    }

    /// Record that the federation's output now commits to the keys of this
    /// epoch.
    pub(crate) async fn shrincs_set_wallet_epoch(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        epoch: u64,
    ) {
        if self.shrincs().is_some() {
            dbtx.insert_entry(&ShrincsWalletEpochKey, &epoch).await;
        }
    }

    /// The script of a new change output with the given tweak.
    pub(crate) async fn change_script_pubkey(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        tweak: &sha256::Hash,
    ) -> ScriptBuf {
        if self.shrincs().is_none() {
            return self.descriptor(tweak).script_pubkey();
        }

        let epoch = self.shrincs_active_epoch(dbtx).await;

        self.shrincs_set_wallet_epoch(dbtx, epoch).await;

        self.shrincs_script_pubkey(dbtx, epoch, tweak).await
    }

    /// Assign the planned one-time keys to the inputs of a newly created
    /// transaction. From here on every guardian will only ever sign this
    /// transaction with them.
    pub(crate) async fn shrincs_commit_plan(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        txid: Txid,
        plan: &TxPlan,
    ) {
        let Some(shrincs) = self.shrincs() else {
            return;
        };

        for input in &plan.inputs {
            if let Some(leaf) = input.leaf {
                let counter = dbtx
                    .insert_entry(&ShrincsLeafCounterKey(input.epoch), &(leaf + 1))
                    .await
                    .unwrap_or(0);

                assert_eq!(counter, leaf, "One-time keys are assigned in order");
            }
        }

        dbtx.insert_new_entry(&ShrincsTxKey(txid), &plan.inputs)
            .await;

        let active_epoch = self.shrincs_active_epoch(dbtx).await;

        let assigned = dbtx
            .get_value(&ShrincsLeafCounterKey(active_epoch))
            .await
            .unwrap_or(0);

        if shrincs.rotation_threshold() <= assigned
            && self.shrincs_key_set(dbtx, active_epoch + 1).await.is_some()
        {
            dbtx.insert_entry(&ShrincsActiveEpochKey, &(active_epoch + 1))
                .await;

            info!(
                target: LOG_MODULE_WALLETV2,
                epoch = active_epoch + 1,
                "Rotating to the next SHRINCS key epoch"
            );
        }
    }

    /// The leaf script and the signed message for every input.
    async fn shrincs_messages(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        tx: &FederationTx,
        inputs: &[ShrincsInput],
    ) -> anyhow::Result<Vec<(KeySet, ScriptBuf, [u8; 32])>> {
        ensure!(
            tx.spent_tx_outs.len() == inputs.len(),
            "Incorrect number of assigned one-time keys"
        );

        let mut scripts = Vec::new();

        let mut prevouts = Vec::new();

        for (spent, input) in tx.spent_tx_outs.iter().zip(inputs) {
            let key_set = self
                .shrincs_key_set(dbtx, input.epoch)
                .await
                .context("The key set of a spent output is incomplete")?;

            prevouts.push(TxOut {
                value: spent.value,
                script_pubkey: script_pubkey(&key_set, &spent.tweak),
            });

            scripts.push((leaf_script(&key_set, &spent.tweak), key_set));
        }

        Ok(scripts
            .into_iter()
            .enumerate()
            .map(|(index, (script, key_set))| {
                let message = sighash(&tx.tx, index, &prevouts, &script);

                (key_set, script, message)
            })
            .collect())
    }

    fn shrincs_signer(&self, epoch: u64) -> Arc<Signer> {
        let mut keys = self.shrincs_keys.lock().expect("Lock is not poisoned");

        keys.entry(epoch)
            .or_insert_with(|| {
                Arc::new(signer(
                    self.cfg
                        .private
                        .shrincs_seed
                        .as_ref()
                        .expect("A SHRINCS wallet is configured with a seed"),
                    epoch,
                    self.shrincs_expect().tree_depth,
                ))
            })
            .clone()
    }

    async fn shrincs_sign_tx(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        txid: Txid,
        tx: &FederationTx,
    ) -> Vec<Vec<u8>> {
        let inputs = dbtx
            .get_value(&ShrincsTxKey(txid))
            .await
            .expect("Consensus assigned one-time keys to every transaction");

        let messages = self
            .shrincs_messages(dbtx, tx, &inputs)
            .await
            .expect("Consensus created a valid transaction");

        inputs
            .iter()
            .zip(messages)
            .map(|(input, (.., message))| {
                self.shrincs_signer(input.epoch).sign(&message, input.leaf)
            })
            .collect()
    }

    /// Our signatures for all pending transactions we have not signed yet,
    /// and our key for the next epoch if we have not published it yet.
    pub(crate) async fn shrincs_proposal(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
    ) -> Vec<WalletConsensusItem> {
        let unsigned_txs = dbtx
            .find_by_prefix(&UnsignedTxPrefix)
            .await
            .map(|(key, tx)| (key.0, tx))
            .collect::<Vec<(Txid, FederationTx)>>()
            .await;

        let mut items = Vec::new();

        for (txid, tx) in &unsigned_txs {
            if dbtx
                .get_value(&ShrincsSignaturesKey(*txid, self.our_peer_id))
                .await
                .is_some()
            {
                continue;
            }

            // Creating a signature is expensive and we are asked for our proposal
            // every second until our signatures are ordered by consensus.
            let cached = self
                .shrincs_signatures
                .lock()
                .expect("Lock is not poisoned")
                .get(txid)
                .cloned();

            let signatures = match cached {
                Some(signatures) => signatures,
                None => {
                    let signatures = self.shrincs_sign_tx(dbtx, *txid, tx).await;

                    self.shrincs_signatures
                        .lock()
                        .expect("Lock is not poisoned")
                        .insert(*txid, signatures.clone());

                    signatures
                }
            };

            items.push(WalletConsensusItem::ShrincsSignatures(*txid, signatures));
        }

        self.shrincs_signatures
            .lock()
            .expect("Lock is not poisoned")
            .retain(|txid, _| unsigned_txs.iter().any(|(unsigned, _)| unsigned == txid));

        let next_epoch = self.shrincs_active_epoch(dbtx).await + 1;

        if self.shrincs_expect().key_sets.len() as u64 <= next_epoch
            && dbtx
                .get_value(&ShrincsKeyKey(next_epoch, self.our_peer_id))
                .await
                .is_none()
        {
            let pk = self.shrincs_signer(next_epoch).public_key();

            items.push(WalletConsensusItem::ShrincsKey(next_epoch, pk));
        }

        items
    }

    pub(crate) async fn process_shrincs_key(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        epoch: u64,
        pk: ShrincsPublicKey,
        peer: PeerId,
    ) -> anyhow::Result<()> {
        let shrincs = self
            .shrincs()
            .context("The federation wallet is not secured by SHRINCS")?;

        ensure!(
            shrincs.key_sets.len() as u64 <= epoch,
            "The keys of this epoch are part of the configuration"
        );

        ensure!(
            epoch == self.shrincs_active_epoch(dbtx).await + 1,
            "Keys are only accepted for the epoch following the active one"
        );

        ensure!(
            dbtx.get_value(&ShrincsKeyKey(epoch, peer)).await.is_none(),
            "Already received a key for this epoch from this peer"
        );

        dbtx.insert_new_entry(&ShrincsKeyKey(epoch, peer), &pk)
            .await;

        debug!(
            target: LOG_MODULE_WALLETV2,
            %peer,
            epoch,
            "Received SHRINCS key for the next epoch"
        );

        Ok(())
    }

    pub(crate) async fn process_shrincs_signatures(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        txid: Txid,
        signatures: Vec<Vec<u8>>,
        peer: PeerId,
    ) -> anyhow::Result<()> {
        let shrincs = self
            .shrincs()
            .context("The federation wallet is not secured by SHRINCS")?;

        let mut unsigned = dbtx
            .get_value(&UnsignedTxKey(txid))
            .await
            .context("Unsigned transaction does not exist")?;

        ensure!(
            dbtx.get_value(&ShrincsSignaturesKey(txid, peer))
                .await
                .is_none(),
            "Already received valid signatures from this peer"
        );

        let inputs = dbtx
            .get_value(&ShrincsTxKey(txid))
            .await
            .context("Transaction has no one-time keys assigned")?;

        let messages = self.shrincs_messages(dbtx, &unsigned, &inputs).await?;

        ensure!(
            messages.len() == signatures.len(),
            "Incorrect number of signatures"
        );

        for ((input, (key_set, _, message)), signature) in
            inputs.iter().zip(&messages).zip(&signatures)
        {
            verify_signature(
                shrincs.tree_depth,
                input,
                message,
                signature,
                key_set
                    .get(&peer)
                    .context("Peer has no key in this epoch")?,
            )?;
        }

        dbtx.insert_new_entry(&ShrincsSignaturesKey(txid, peer), &signatures)
            .await;

        let signatures = dbtx
            .find_by_prefix(&ShrincsSignaturesTxidPrefix(txid))
            .await
            .map(|(key, signatures)| (key.1, signatures))
            .collect::<BTreeMap<PeerId, Vec<Vec<u8>>>>()
            .await;

        if signatures.len() == self.cfg.consensus.bitcoin_pks.to_num_peers().threshold() {
            dbtx.remove_entry(&UnsignedTxKey(txid)).await;

            dbtx.remove_by_prefix(&ShrincsSignaturesTxidPrefix(txid))
                .await;

            for (index, (key_set, script, _)) in messages.iter().enumerate() {
                let signatures = key_set
                    .keys()
                    .map(|peer| signatures.get(peer).map(|sigs| sigs[index].clone()))
                    .collect::<Vec<Option<Vec<u8>>>>();

                unsigned.tx.input[index].witness = witness(script, &signatures);
            }

            dbtx.insert_new_entry(&UnconfirmedTxKey(txid), &unsigned)
                .await;

            // The pending entry is dropped once the transaction is final, this
            // copy keeps the witnesses inspectable.
            dbtx.insert_new_entry(&ShrincsSignedTxKey(txid), &unsigned)
                .await;

            if let Err(err) = self.btc_rpc.submit_transaction(unsigned.tx).await {
                debug!(
                    target: LOG_MODULE_WALLETV2,
                    err = %err.fmt_compact(),
                    "Error broadcasting finalized transaction"
                );
            }
        }

        Ok(())
    }

    /// A federation transaction with the one-time keys consensus assigned to
    /// its inputs, the messages the guardians sign and their signatures.
    pub(crate) async fn shrincs_tx_info(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        txid: Txid,
    ) -> Option<ShrincsTxInfo> {
        self.shrincs()?;

        let inputs = dbtx.get_value(&ShrincsTxKey(txid)).await?;

        let (status, tx) = match dbtx.get_value(&UnsignedTxKey(txid)).await {
            Some(tx) => (ShrincsTxStatus::Unsigned, tx),
            None => {
                let tx = dbtx.get_value(&ShrincsSignedTxKey(txid)).await?;

                match dbtx.get_value(&UnconfirmedTxKey(txid)).await {
                    Some(..) => (ShrincsTxStatus::Signed, tx),
                    None => (ShrincsTxStatus::Final, tx),
                }
            }
        };

        let messages = self.shrincs_messages(dbtx, &tx, &inputs).await.ok()?;

        let shares = dbtx
            .find_by_prefix(&ShrincsSignaturesTxidPrefix(txid))
            .await
            .map(|(key, signatures)| (key.1, signatures))
            .collect::<BTreeMap<PeerId, Vec<Vec<u8>>>>()
            .await;

        let inputs = inputs
            .iter()
            .zip(&tx.spent_tx_outs)
            .zip(messages)
            .enumerate()
            .map(
                |(index, ((input, spent), (key_set, leaf_script, message)))| {
                    let signatures = match status {
                        ShrincsTxStatus::Unsigned => shares
                            .iter()
                            .filter_map(|(peer, signatures)| {
                                Some((*peer, ShrincsSignature(signatures.get(index)?.clone())))
                            })
                            .collect(),
                        // The witness holds one element per key in reverse order,
                        // left empty for every guardian that did not sign.
                        ShrincsTxStatus::Signed | ShrincsTxStatus::Final => key_set
                            .keys()
                            .rev()
                            .zip(tx.tx.input[index].witness.iter())
                            .filter(|(_, signature)| !signature.is_empty())
                            .map(|(peer, signature)| (*peer, ShrincsSignature(signature.to_vec())))
                            .collect(),
                    };

                    ShrincsTxInputInfo {
                        epoch: input.epoch,
                        leaf: input.leaf,
                        value: spent.value,
                        tweak: spent.tweak,
                        script_pubkey: script_pubkey(&key_set, &spent.tweak),
                        leaf_script,
                        sighash: TapSighash::from_byte_array(message),
                        signatures,
                    }
                },
            )
            .collect();

        Some(ShrincsTxInfo {
            status,
            tx: tx.tx,
            vbytes: tx.vbytes,
            fee: tx.fee,
            inputs,
        })
    }

    /// How many one-time keys of every key epoch are assigned.
    pub(crate) async fn shrincs_leaf_usage(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
    ) -> ShrincsLeafUsage {
        if self.shrincs().is_none() {
            return ShrincsLeafUsage::default();
        }

        ShrincsLeafUsage {
            active_epoch: self.shrincs_active_epoch(dbtx).await,
            wallet_epoch: dbtx.get_value(&ShrincsWalletEpochKey).await,
            assigned: dbtx
                .find_by_prefix(&ShrincsLeafCounterPrefix)
                .await
                .map(|(key, assigned)| (key.0, assigned))
                .collect()
                .await,
        }
    }

    /// The fee for claiming a deposit made to an address of the given epoch.
    pub(crate) async fn shrincs_receive_fee(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        epoch: u64,
    ) -> Option<Amount> {
        let vbytes = self.plan_receive(dbtx, epoch).await.vbytes;

        self.consensus_fee(dbtx, vbytes).await
    }
}

/// A depositor's claim key has to have signed over the claimed output, the
/// fee and the key that signs the transaction.
pub(crate) fn verify_claim(input: &WalletInputV1) -> bool {
    bdk_shrincs::verify(
        &claim_message(input.output_index, input.fee, &input.auth_key),
        &input.signature,
        CLAIM_CONTEXT,
        &bdk_shrincs::PublicKey::from_bytes(input.claim_pk.0),
    )
}

/// A guardian's signature has to be valid and made with exactly the one-time
/// key consensus assigned to the input. A stateless signature is only
/// accepted if consensus assigned no one-time key, since it would otherwise
/// inflate the transaction beyond the size its fee was paid for.
pub(crate) fn verify_signature(
    tree_depth: u8,
    input: &ShrincsInput,
    message: &[u8; 32],
    signature: &[u8],
    pk: &ShrincsPublicKey,
) -> anyhow::Result<()> {
    match (input.leaf, bdk_shrincs::signature_kind(signature)) {
        (
            Some(leaf),
            Some(SignatureKind::Stateful {
                leaf_height,
                leaf_index,
            }),
        ) => {
            ensure!(
                leaf_height == FXMSS_HEIGHT - tree_depth,
                "Signature was made with a tree of a different depth"
            );

            ensure!(
                leaf_index == leaf,
                "Signature was not made with the assigned one-time key"
            );
        }
        (None, Some(SignatureKind::Stateless)) => {}
        (Some(..), Some(SignatureKind::Stateless)) => {
            bail!("Stateless signature for an input with an assigned one-time key")
        }
        (None, Some(SignatureKind::Stateful { .. })) => {
            bail!("Stateful signature for an input of an exhausted key epoch")
        }
        (_, None) => bail!("Malformed SHRINCS signature"),
    }

    ensure!(
        bdk_shrincs::verify(
            message,
            signature,
            CONTEXT,
            &bdk_shrincs::PublicKey::from_bytes(pk.0)
        ),
        "Invalid SHRINCS signature"
    );

    Ok(())
}
