use std::collections::BTreeMap;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
use fedimint_core::{NumPeersExt, PeerId};
use fedimint_walletv2_common::WalletInputV1;
use fedimint_walletv2_common::shrincs::{
    CLAIM_CONTEXT, CONTEXT, CONTROL_BLOCK, KeySet, STATELESS_SIGNATURE_SIZE, ShrincsPublicKey,
    ShrincsSeed, claim_message, leaf_script, script_pubkey, sighash, stateful_signature_size,
    witness,
};

use super::{ShrincsInput, signer, verify_claim, verify_signature};

const TREE_DEPTH: u8 = 4;

fn seed(peer: u8) -> ShrincsSeed {
    ShrincsSeed([peer + 1; 32])
}

fn sign(peer: u8, epoch: u64, message: &[u8; 32], leaf: Option<u64>) -> Vec<u8> {
    signer(&seed(peer), epoch, TREE_DEPTH).sign(message, leaf)
}

fn public_key(peer: u8, epoch: u64) -> ShrincsPublicKey {
    signer(&seed(peer), epoch, TREE_DEPTH).public_key()
}

fn input(leaf: Option<u64>) -> ShrincsInput {
    ShrincsInput { epoch: 0, leaf }
}

#[test]
fn epoch_keys_are_deterministic_and_distinct() {
    assert_eq!(public_key(0, 0), public_key(0, 0));

    assert_ne!(public_key(0, 0), public_key(0, 1));

    assert_ne!(public_key(0, 0), public_key(1, 0));
}

#[test]
fn signature_with_the_assigned_one_time_key_is_accepted() {
    let message = [7; 32];

    let signature = sign(0, 0, &message, Some(5));

    assert_eq!(signature.len(), stateful_signature_size(TREE_DEPTH));

    // A guardian replaying consensus derives the very same signature.
    assert_eq!(signature, sign(0, 0, &message, Some(5)));

    verify_signature(
        TREE_DEPTH,
        &input(Some(5)),
        &message,
        &signature,
        &public_key(0, 0),
    )
    .expect("Signature with the assigned one-time key is valid");
}

#[test]
fn signature_with_another_one_time_key_is_rejected() {
    let message = [7; 32];

    let signature = sign(0, 0, &message, Some(6));

    // The signature itself is valid, it just uses a one-time key consensus
    // did not assign to this input.
    assert!(bdk_shrincs::verify(
        &message,
        &signature,
        CONTEXT,
        &bdk_shrincs::PublicKey::from_bytes(public_key(0, 0).0)
    ));

    assert!(
        verify_signature(
            TREE_DEPTH,
            &input(Some(5)),
            &message,
            &signature,
            &public_key(0, 0),
        )
        .is_err()
    );
}

#[test]
fn signature_for_another_message_key_or_epoch_is_rejected() {
    let message = [7; 32];

    let signature = sign(0, 0, &message, Some(5));

    for (message, pk) in [
        ([8; 32], public_key(0, 0)),
        (message, public_key(1, 0)),
        (message, public_key(0, 1)),
    ] {
        assert!(verify_signature(TREE_DEPTH, &input(Some(5)), &message, &signature, &pk).is_err());
    }
}

#[test]
fn stateless_signature_is_only_accepted_for_an_exhausted_epoch() {
    let message = [7; 32];

    let stateless = sign(0, 0, &message, None);

    assert_eq!(stateless.len(), STATELESS_SIGNATURE_SIZE);

    verify_signature(
        TREE_DEPTH,
        &input(None),
        &message,
        &stateless,
        &public_key(0, 0),
    )
    .expect("Stateless signature for an exhausted epoch is valid");

    assert!(
        verify_signature(
            TREE_DEPTH,
            &input(Some(5)),
            &message,
            &stateless,
            &public_key(0, 0),
        )
        .is_err()
    );

    let stateful = sign(0, 0, &message, Some(5));

    assert!(
        verify_signature(
            TREE_DEPTH,
            &input(None),
            &message,
            &stateful,
            &public_key(0, 0)
        )
        .is_err()
    );
}

#[test]
fn malformed_signature_is_rejected() {
    let message = [7; 32];

    let mut signature = sign(0, 0, &message, Some(5));

    signature.pop();

    assert!(
        verify_signature(
            TREE_DEPTH,
            &input(Some(5)),
            &message,
            &signature,
            &public_key(0, 0),
        )
        .is_err()
    );

    assert!(
        verify_signature(
            TREE_DEPTH,
            &input(Some(5)),
            &message,
            &[],
            &public_key(0, 0)
        )
        .is_err()
    );
}

/// Evaluate a witness against the federation's leaf script the way a node
/// implementing the draft opcodes would: every key consumes one signature,
/// an empty signature counts as zero, a non-empty one has to be valid, and
/// the number of valid signatures has to equal the threshold.
fn satisfies_leaf_script(
    key_set: &KeySet,
    tweak: &sha256::Hash,
    message: &[u8; 32],
    witness: &Witness,
) -> bool {
    let mut stack = witness.iter().collect::<Vec<&[u8]>>();

    if stack.pop() != Some(CONTROL_BLOCK.as_slice()) {
        return false;
    }

    if stack.pop() != Some(leaf_script(key_set, tweak).as_bytes()) {
        return false;
    }

    let mut valid = 0;

    for pk in key_set.values() {
        let Some(signature) = stack.pop() else {
            return false;
        };

        if signature.is_empty() {
            continue;
        }

        if !bdk_shrincs::verify(
            message,
            signature,
            CONTEXT,
            &bdk_shrincs::PublicKey::from_bytes(pk.0),
        ) {
            return false;
        }

        valid += 1;
    }

    stack.is_empty() && valid == key_set.to_num_peers().threshold()
}

#[test]
fn threshold_of_signatures_satisfies_the_leaf_script() {
    let key_set = (0..4)
        .map(|peer| (PeerId::from(u16::from(peer)), public_key(peer, 0)))
        .collect::<KeySet>();

    let tweak = sha256::Hash::hash(b"tweak");

    let prevouts = vec![TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: script_pubkey(&key_set, &tweak),
    }];

    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: script_pubkey(&key_set, &sha256::Hash::hash(b"change")),
        }],
    };

    let script = leaf_script(&key_set, &tweak);

    let message = sighash(&tx, 0, &prevouts, &script);

    let signatures = (0..4)
        .map(|peer| (peer, sign(peer, 0, &message, Some(3))))
        .collect::<BTreeMap<u8, Vec<u8>>>();

    let witness_of = |signers: &[u8]| {
        let signatures = (0..4)
            .map(|peer| signers.contains(&peer).then(|| signatures[&peer].clone()))
            .collect::<Vec<Option<Vec<u8>>>>();

        witness(&script, &signatures)
    };

    // Any threshold of the guardians can spend.
    for signers in [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]] {
        assert!(satisfies_leaf_script(
            &key_set,
            &tweak,
            &message,
            &witness_of(&signers)
        ));
    }

    // Fewer than a threshold cannot.
    assert!(!satisfies_leaf_script(
        &key_set,
        &tweak,
        &message,
        &witness_of(&[0, 1])
    ));

    // The signatures commit to the transaction.
    assert!(!satisfies_leaf_script(
        &key_set,
        &tweak,
        &[0; 32],
        &witness_of(&[0, 1, 2])
    ));
}

fn claim(output_index: u64, fee: u64, auth_key: u8) -> WalletInputV1 {
    let (sk, pk) = bdk_shrincs::keygen(&[9; 48], bdk_shrincs::Structure::unbalanced(1))
        .expect("Valid structure");

    let auth_key = secp256k1::SecretKey::from_slice(&[auth_key; 32])
        .expect("Valid secret key")
        .public_key(secp256k1::SECP256K1);

    let fee = Amount::from_sat(fee);

    let signature = bdk_shrincs::sign(
        &claim_message(output_index, fee, &auth_key),
        CLAIM_CONTEXT,
        &sk,
        None,
        None,
    )
    .expect("Failed to sign");

    WalletInputV1 {
        output_index,
        fee,
        claim_pk: ShrincsPublicKey(pk.to_bytes()),
        grind: 0,
        auth_key,
        signature,
    }
}

#[test]
fn claim_signature_authorizes_one_output_fee_and_transaction_key() {
    let valid = claim(5, 1000, 1);

    assert_eq!(valid.signature.len(), STATELESS_SIGNATURE_SIZE);

    assert!(verify_claim(&valid));

    // The signature of an earlier claim does not authorize claiming another
    // deposit to the same address.
    assert!(!verify_claim(&WalletInputV1 {
        output_index: 6,
        ..valid.clone()
    }));

    assert!(!verify_claim(&WalletInputV1 {
        fee: Amount::from_sat(999),
        ..valid.clone()
    }));

    // Nor does it authorize a transaction signed by another key.
    assert!(!verify_claim(&WalletInputV1 {
        auth_key: claim(5, 1000, 2).auth_key,
        ..valid.clone()
    }));

    assert!(!verify_claim(&WalletInputV1 {
        claim_pk: ShrincsPublicKey([1; 48]),
        ..valid
    }));
}
