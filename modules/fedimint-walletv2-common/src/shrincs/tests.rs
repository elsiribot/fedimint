use bitcoin::absolute::LockTime;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::LeafVersion;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, Sequence, TapLeafHash, Transaction, TxIn, TxOut, Witness,
};
use fedimint_core::PeerId;

use super::{
    CONTROL_BLOCK, KeySet, STATELESS_SIGNATURE_SIZE, ShrincsPublicKey, address, claim_message,
    claim_tweak, epoch_start_index, index_claim_key, index_epoch, index_grind, is_p2mr,
    leaf_script, next_claim_key_start_index, script_pubkey, sighash, stateful_signature_size,
    tx_vbytes, witness,
};
use crate::StandardScript;

fn key_set(peers: u16) -> KeySet {
    (0..peers)
        .map(|peer| {
            (
                PeerId::from(peer),
                ShrincsPublicKey([u8::try_from(peer + 1).expect("Small test peer id"); 48]),
            )
        })
        .collect()
}

fn tweak(byte: u8) -> sha256::Hash {
    sha256::Hash::from_byte_array([byte; 32])
}

#[test]
fn leaf_script_is_a_threshold_of_shrincs_checks() {
    let script = leaf_script(&key_set(4), &tweak(7));

    let mut expected = vec![0x20];
    expected.extend([7; 32]);
    expected.push(0x75); // OP_DROP

    for (peer, opcode) in [(1, 0xd2), (2, 0xd4), (3, 0xd4), (4, 0xd4)] {
        expected.push(0x30);
        expected.extend([peer; 48]);
        expected.push(opcode);
    }

    expected.push(0x53); // OP_PUSHNUM_3
    expected.push(0x9c); // OP_NUMEQUAL

    assert_eq!(script.as_bytes(), expected.as_slice());
}

#[test]
fn output_commits_to_the_leaf_hash_as_witness_v2() {
    let pks = key_set(4);

    let script_pubkey = script_pubkey(&pks, &tweak(7));

    let leaf_hash = TapLeafHash::from_script(&leaf_script(&pks, &tweak(7)), LeafVersion::TapScript);

    let mut expected = vec![0x52, 0x20];
    expected.extend(leaf_hash.to_byte_array());

    assert_eq!(script_pubkey.as_bytes(), expected.as_slice());

    assert!(is_p2mr(&script_pubkey));

    assert!(
        address(&pks, &tweak(7), Network::Regtest)
            .to_string()
            .starts_with("bcrt1z")
    );
}

#[test]
fn every_tweak_and_key_set_yields_a_distinct_output() {
    let pks = key_set(4);

    assert_ne!(
        script_pubkey(&pks, &tweak(1)),
        script_pubkey(&pks, &tweak(2))
    );

    assert_ne!(
        script_pubkey(&pks, &tweak(1)),
        script_pubkey(&key_set(5), &tweak(1))
    );
}

#[test]
fn sighash_differs_from_a_schnorr_check_only_in_the_key_version() {
    let pks = key_set(4);

    let script = leaf_script(&pks, &tweak(7));

    let prevouts = vec![TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: script_pubkey(&pks, &tweak(7)),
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
            script_pubkey: script_pubkey(&pks, &tweak(8)),
        }],
    };

    let schnorr_sighash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            TapLeafHash::from_script(&script, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .expect("Valid prevouts");

    let shrincs_sighash = sighash(&tx, 0, &prevouts, &script);

    assert_ne!(shrincs_sighash, schnorr_sighash.to_byte_array());

    // The message is deterministic and commits to the spent output.
    assert_eq!(shrincs_sighash, sighash(&tx, 0, &prevouts, &script));

    let other_prevouts = vec![TxOut {
        value: Amount::from_sat(100_001),
        script_pubkey: script_pubkey(&pks, &tweak(7)),
    }];

    assert_ne!(shrincs_sighash, sighash(&tx, 0, &other_prevouts, &script));
}

#[test]
fn witness_lists_signatures_in_reverse_key_order() {
    let script = leaf_script(&key_set(4), &tweak(7));

    let witness = witness(
        &script,
        &[Some(vec![1; 3]), None, Some(vec![3; 3]), Some(vec![4; 3])],
    );

    let elements: Vec<&[u8]> = witness.iter().collect();

    assert_eq!(
        elements,
        vec![
            [4; 3].as_slice(),
            [3; 3].as_slice(),
            [].as_slice(),
            [1; 3].as_slice(),
            script.as_bytes(),
            CONTROL_BLOCK.as_slice(),
        ]
    );
}

#[test]
fn signature_sizes_match_the_draft_specification() {
    assert_eq!(stateful_signature_size(1), 548);
    assert_eq!(stateful_signature_size(4), 596);
    assert_eq!(stateful_signature_size(16), 789);
    assert_eq!(stateful_signature_size(20), 854);
}

#[test]
fn transaction_size_matches_a_serialized_transaction() {
    let pks = key_set(4);

    let script = leaf_script(&pks, &tweak(7));

    for signature_sizes in [
        vec![stateful_signature_size(16)],
        vec![stateful_signature_size(16), STATELESS_SIGNATURE_SIZE],
    ] {
        let input = signature_sizes
            .iter()
            .map(|size| TxIn {
                previous_output: OutPoint::null(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: witness(
                    &script,
                    &[
                        Some(vec![0; *size]),
                        Some(vec![0; *size]),
                        None,
                        Some(vec![0; *size]),
                    ],
                ),
            })
            .collect();

        let tx = Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input,
            output: vec![
                TxOut {
                    value: Amount::from_sat(90_000),
                    script_pubkey: script_pubkey(&pks, &tweak(8)),
                };
                2
            ],
        };

        let vbytes = tx_vbytes(&pks, &signature_sizes, 2);

        // Our estimate reserves a few weight units more than the serialized
        // transaction needs, as the existing estimate for P2WSH does.
        assert!(tx.vsize() as u64 <= vbytes);
        assert!(vbytes <= tx.vsize() as u64 + 3);
    }
}

#[test]
fn address_indices_are_partitioned_by_epoch() {
    assert_eq!(index_epoch(0), 0);
    assert_eq!(index_epoch(epoch_start_index(1) - 1), 0);
    assert_eq!(index_epoch(epoch_start_index(1)), 1);
    assert_eq!(index_epoch(epoch_start_index(7) + 12345), 7);
}

#[test]
fn federation_can_withdraw_to_a_p2mr_address() {
    let address = address(&key_set(4), &tweak(7), Network::Signet);

    assert!(address.to_string().starts_with("tb1z"));

    let destination = StandardScript::from_address(&address).expect("P2MR is a standard script");

    assert!(matches!(destination, StandardScript::P2MR(..)));

    assert_eq!(destination.script_pubkey(), Some(address.script_pubkey()));
}

#[test]
fn address_indices_within_an_epoch_are_partitioned_by_claim_key() {
    let index = epoch_start_index(3) + (7 << 20) + 12345;

    assert_eq!(index_epoch(index), 3);
    assert_eq!(index_grind(index), 12345);

    // Every grind counter of an address belongs to the same claim key.
    assert_eq!(index_claim_key(index), index_claim_key(index - 12345));

    let next = next_claim_key_start_index(index);

    assert_eq!(index_claim_key(next), index_claim_key(index) + 1);
    assert_eq!(index_grind(next), 0);
    assert_eq!(index_epoch(next), 3);

    // The claim keys of different epochs are distinct.
    assert_ne!(index_claim_key(index), index_claim_key(index - (3 << 40)));
}

#[test]
fn claim_commits_to_the_key_the_counter_the_output_and_the_fee() {
    let claim_pk = ShrincsPublicKey([7; 48]);

    assert_ne!(claim_tweak(&claim_pk, 1), claim_tweak(&claim_pk, 2));

    assert_ne!(
        claim_tweak(&claim_pk, 1),
        claim_tweak(&ShrincsPublicKey([8; 48]), 1)
    );

    let auth_key = secp256k1::SecretKey::from_slice(&[1; 32])
        .expect("Valid secret key")
        .public_key(secp256k1::SECP256K1);

    let other_auth_key = secp256k1::SecretKey::from_slice(&[2; 32])
        .expect("Valid secret key")
        .public_key(secp256k1::SECP256K1);

    let message = claim_message(5, Amount::from_sat(1000), &auth_key);

    assert_ne!(message, claim_message(6, Amount::from_sat(1000), &auth_key));
    assert_ne!(message, claim_message(5, Amount::from_sat(1001), &auth_key));
    assert_ne!(
        message,
        claim_message(5, Amount::from_sat(1000), &other_auth_key)
    );
}
