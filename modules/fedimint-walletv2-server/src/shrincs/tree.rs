//! A SHRINCS signer that keeps its tree of one-time public keys in memory.
//!
//! The signing function of `bdk_shrincs` recomputes the whole tree to derive
//! the authentication path of a single leaf, which costs as many one-time key
//! generations as the tree has leaves for every signature. The path only
//! depends on the leaf, so we compute the tree once per key and assemble the
//! signature from the same building blocks the library uses.

use std::fmt;

use bdk_shrincs::internals::{
    Adrs, Hasher, Node, h_msg_sf, prf_msg_sf, wots_c_pubkey_gen, wots_c_sign,
};
use bdk_shrincs::{FXMSS_HEIGHT, Structure};
use fedimint_walletv2_common::shrincs::{CONTEXT, ShrincsPublicKey};

#[cfg(test)]
mod tests;

pub struct Signer {
    sk: bdk_shrincs::SecretKey,
    pk: bdk_shrincs::PublicKey,
    tree_depth: u8,
    /// The nodes of the tree by level, starting with the one-time public
    /// keys and ending with the level below the root.
    levels: Vec<Vec<Node>>,
}

fn part(sk: &[u8; bdk_shrincs::SECRET_KEY_SIZE], start: usize) -> Node {
    sk[start..start + 16]
        .try_into()
        .expect("A node is sixteen bytes")
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("public_key", &self.public_key())
            .field("tree_depth", &self.tree_depth)
            .finish_non_exhaustive()
    }
}

impl Signer {
    pub fn new(seed: &[u8; bdk_shrincs::SEED_SIZE], tree_depth: u8) -> Self {
        let structure = Structure::balanced(tree_depth).expect("The tree depth is validated");

        let (sk, pk) = bdk_shrincs::keygen_with_limit(seed, structure, 1 << tree_depth)
            .expect("The tree depth is validated");

        let sk_bytes = sk.to_bytes();

        let sk_seed = part(&sk_bytes, 0);

        let hasher = Hasher::new(&part(&sk_bytes, 32));

        let leaf_height = FXMSS_HEIGHT - tree_depth;

        let mut level: Vec<Node> = (0..1u64 << tree_depth)
            .map(|index| wots_c_pubkey_gen(&hasher, &sk_seed, leaf_height, index, true, tree_depth))
            .collect();

        let mut levels = Vec::new();

        for height in leaf_height + 1..=FXMSS_HEIGHT {
            let parents = level
                .chunks_exact(2)
                .zip(0u64..)
                .map(|(children, index)| {
                    hasher.h2(&Adrs::fxmss_tree(height, index), &children[0], &children[1])
                })
                .collect();

            levels.push(std::mem::replace(&mut level, parents));
        }

        assert_eq!(
            level,
            vec![pk.sf_root()],
            "Our tree does not match the public key"
        );

        Self {
            sk,
            pk,
            tree_depth,
            levels,
        }
    }

    pub fn public_key(&self) -> ShrincsPublicKey {
        ShrincsPublicKey(self.pk.to_bytes())
    }

    /// Sign with the one-time key at the given leaf, or statelessly if there
    /// is none.
    pub fn sign(&self, message: &[u8], leaf: Option<u64>) -> Vec<u8> {
        let signature = match leaf {
            Some(leaf) => self.sign_stateful(message, leaf),
            None => bdk_shrincs::sign_with_limit(message, CONTEXT, &self.sk, None, None, 0)
                .expect("The context is short enough"),
        };

        // We assemble compact signatures ourselves, so we never hand one out
        // that does not verify.
        assert!(
            bdk_shrincs::verify(message, &signature, CONTEXT, &self.pk),
            "Created an invalid SHRINCS signature"
        );

        signature
    }

    fn sign_stateful(&self, message: &[u8], leaf: u64) -> Vec<u8> {
        assert!(leaf < 1 << self.tree_depth, "The leaf is not in the tree");

        let sk = self.sk.to_bytes();

        let sk_seed = part(&sk, 0);
        let sk_prf = part(&sk, 16);
        let pk_seed = part(&sk, 32);
        let sl_root = part(&sk, 48);
        let sf_root = part(&sk, 66);

        let leaf_height = FXMSS_HEIGHT - self.tree_depth;

        let context_len = u8::try_from(CONTEXT.len()).expect("The context is short enough");

        // The signature is bound to the context and the stateless key.
        let prefix = [0, context_len];

        let bound: [&[u8]; 4] = [&prefix, CONTEXT, &sl_root, message];

        let randomizer = prf_msg_sf(&sk_prf, &pk_seed, leaf_height, leaf, &bound);

        let digest = h_msg_sf(&randomizer, &pk_seed, &sf_root, leaf_height, leaf, &bound);

        let index_size = usize::from(self.tree_depth.min(64)).div_ceil(8);

        let mut signature = vec![leaf_height];

        signature.extend(randomizer);

        signature.extend(&leaf.to_be_bytes()[8 - index_size..]);

        wots_c_sign(
            &Hasher::new(&pk_seed),
            &digest,
            &sk_seed,
            leaf_height,
            leaf,
            true,
            self.tree_depth,
            &mut signature,
        )
        .expect("Grinding a one-time signature practically never fails");

        for (level, nodes) in self.levels.iter().enumerate() {
            let sibling = usize::try_from((leaf >> level) ^ 1).expect("The tree fits in memory");

            signature.extend(nodes[sibling]);
        }

        signature
    }
}
