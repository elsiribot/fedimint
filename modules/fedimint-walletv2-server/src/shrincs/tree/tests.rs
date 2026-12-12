use bdk_shrincs::Structure;
use fedimint_walletv2_common::shrincs::{
    CONTEXT, STATELESS_SIGNATURE_SIZE, stateful_signature_size,
};

use super::Signer;

/// The signature the library creates by recomputing the tree.
fn reference_signature(seed: &[u8; 48], tree_depth: u8, message: &[u8], leaf: u64) -> Vec<u8> {
    let structure = Structure::balanced(tree_depth).expect("Valid tree depth");

    let (sk, ..) =
        bdk_shrincs::keygen_with_limit(seed, structure, 1 << tree_depth).expect("Valid tree depth");

    bdk_shrincs::sign_with_limit(message, CONTEXT, &sk, Some(leaf), None, 1 << tree_depth)
        .expect("Valid leaf")
}

#[test]
fn cached_tree_yields_the_signatures_of_the_library() {
    let seed = [7; 48];

    let signer = Signer::new(&seed, 4);

    for leaf in 0..16 {
        let message = [u8::try_from(leaf).expect("Small leaf index"); 32];

        let signature = signer.sign(&message, Some(leaf));

        assert_eq!(signature.len(), stateful_signature_size(4));

        assert_eq!(signature, reference_signature(&seed, 4, &message, leaf));
    }
}

#[test]
fn cached_tree_matches_the_library_for_a_multi_byte_leaf_index() {
    let seed = [9; 48];

    let signer = Signer::new(&seed, 10);

    for leaf in [0, 255, 256, 1023] {
        let signature = signer.sign(&[3; 32], Some(leaf));

        assert_eq!(signature.len(), stateful_signature_size(10));

        assert_eq!(signature, reference_signature(&seed, 10, &[3; 32], leaf));
    }
}

#[test]
fn signs_statelessly_without_a_leaf() {
    let signature = Signer::new(&[7; 48], 4).sign(&[1; 32], None);

    assert_eq!(signature.len(), STATELESS_SIGNATURE_SIZE);
}
