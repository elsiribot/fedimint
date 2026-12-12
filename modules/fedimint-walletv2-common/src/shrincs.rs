//! Script layer for a federation wallet secured by SHRINCS hash-based
//! signatures, following the draft `HashCover` proposal: a BIP 360 P2MR output
//! (witness version 2 committing directly to a script tree Merkle root) whose
//! single tapscript leaf is a k-of-n `OP_CHECKSHRINCSADD` threshold.
//!
//! Everything here is built by hand on top of stock `rust-bitcoin`; no
//! descriptor library understands these opcodes yet. All values marked
//! provisional by the drafts are constants in this module.
//!
//! This module only handles scripts, sighashes and sizes. It contains no
//! SHRINCS cryptography, so that the client does not depend on it.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::opcodes::Opcode;
use bitcoin::opcodes::all::{OP_DROP, OP_NUMEQUAL};
use bitcoin::script::Builder;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bitcoin::taproot::LeafVersion;
use bitcoin::{
    Address, Network, Script, ScriptBuf, TapLeafHash, Transaction, TxOut, VarInt, Witness,
    WitnessProgram, WitnessVersion,
};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::{NumPeersExt, PeerId, weight_to_vbytes};
use secp256k1::PublicKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[cfg(test)]
mod tests;

/// Provisional opcode value of `OP_CHECKSHRINCS`.
pub const OP_CHECKSHRINCS: u8 = 0xd2;

/// Provisional opcode value of `OP_CHECKSHRINCSADD`.
pub const OP_CHECKSHRINCSADD: u8 = 0xd4;

/// The `key_version` byte committed to by the BIP 342 signature message of a
/// SHRINCS signature check.
pub const KEY_VERSION: u8 = 0x03;

/// The SHRINCS signing context of a tapscript signature check.
pub const CONTEXT: &[u8] = b"bitcoin/tapscript";

/// The control block of a spend from a single leaf P2MR script tree: the
/// leaf version `0xc0` with the parity bit set and no Merkle path.
pub const CONTROL_BLOCK: [u8; 1] = [0xc1];

/// Byte size of a SHRINCS public key.
pub const PUBLIC_KEY_SIZE: usize = 48;

/// Byte size of a stateless SHRINCS signature.
pub const STATELESS_SIGNATURE_SIZE: usize = 5777;

/// The largest tree depth we allow a federation to configure. A signer
/// recomputes the tree for every signature, so this bounds the cost of signing.
pub const MAX_TREE_DEPTH: u8 = 20;

/// The SHRINCS signing context of a deposit claim.
pub const CLAIM_CONTEXT: &[u8] = b"fedimint/walletv2/claim";

/// Client address indices are partitioned by key epoch: the bits above this
/// shift select the epoch whose keys the address commits to.
const EPOCH_INDEX_SHIFT: u32 = 40;

/// The bits of a client address index below this shift are a counter the
/// client grinds until the address passes the federation's receive filter.
/// The bits above it select the claim key, so that finding an address costs
/// one key generation instead of one for every counter value tried.
const GRIND_INDEX_BITS: u32 = 20;

/// The claim key a client address index belongs to.
pub fn index_claim_key(index: u64) -> u64 {
    index >> GRIND_INDEX_BITS
}

/// The grind counter of a client address index.
pub fn index_grind(index: u64) -> u32 {
    u32::try_from(index & ((1 << GRIND_INDEX_BITS) - 1)).expect("The counter is twenty bits")
}

/// The first client address index of the claim key following the one this
/// index belongs to.
pub fn next_claim_key_start_index(index: u64) -> u64 {
    (index_claim_key(index) + 1) << GRIND_INDEX_BITS
}

/// The value a deposit address commits to in place of a key tweak: the hash
/// of the depositor's SHRINCS claim key and its grind counter.
pub fn claim_tweak(claim_pk: &ShrincsPublicKey, grind: u32) -> sha256::Hash {
    (*claim_pk, grind).consensus_hash()
}

/// The message a depositor signs with its claim key. It delegates the claim
/// of one output for one fee to the key that signs the transaction, so the
/// signature authorizes nothing else, not even another deposit to the same
/// address.
pub fn claim_message(output_index: u64, fee: bitcoin::Amount, auth_key: &PublicKey) -> [u8; 32] {
    (output_index, fee, *auth_key)
        .consensus_hash::<sha256::Hash>()
        .to_byte_array()
}

/// The key epoch a client address index belongs to.
pub fn index_epoch(index: u64) -> u64 {
    index >> EPOCH_INDEX_SHIFT
}

/// The first client address index of a key epoch.
pub fn epoch_start_index(epoch: u64) -> u64 {
    epoch << EPOCH_INDEX_SHIFT
}

/// A 48-byte SHRINCS public key: `pk_seed || sl_root || sf_root`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encodable, Decodable)]
pub struct ShrincsPublicKey(pub [u8; PUBLIC_KEY_SIZE]);

impl fmt::Display for ShrincsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.as_hex())
    }
}

impl fmt::Debug for ShrincsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShrincsPublicKey({self})")
    }
}

impl FromStr for ShrincsPublicKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = Vec::<u8>::from_hex(s)?;

        let bytes = <[u8; PUBLIC_KEY_SIZE]>::try_from(bytes)
            .map_err(|_| anyhow::anyhow!("A SHRINCS public key is 48 bytes"))?;

        Ok(Self(bytes))
    }
}

impl Serialize for ShrincsPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ShrincsPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// The secret a guardian derives the SHRINCS keys of all its key epochs from.
///
/// It is independent of the guardian's elliptic curve keys: their public keys
/// are part of the public config, so anything derived from their secret keys
/// would fall to the same attacker the hash-based signatures defend against.
#[derive(Clone, PartialEq, Eq)]
pub struct ShrincsSeed(pub [u8; 32]);

impl fmt::Debug for ShrincsSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShrincsSeed(<redacted>)")
    }
}

impl Serialize for ShrincsSeed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.as_hex().to_string())
    }
}

impl<'de> Deserialize<'de> for ShrincsSeed {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <[u8; 32]>::from_hex(&String::deserialize(deserializer)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// The SHRINCS public keys of all guardians for one key epoch.
pub type KeySet = BTreeMap<PeerId, ShrincsPublicKey>;

/// The federation's SHRINCS parameters, fixed at config generation.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, Encodable, Decodable)]
pub struct ShrincsDescriptor {
    /// Depth of every guardian's balanced tree of one-time keys. A key can
    /// issue `2^tree_depth` compact signatures.
    pub tree_depth: u8,
    /// The guardians' public keys for the first key epochs, starting at
    /// epoch zero. Later epochs are published through consensus.
    pub key_sets: Vec<KeySet>,
}

impl ShrincsDescriptor {
    /// The number of compact signatures each guardian key of an epoch can
    /// issue.
    pub fn capacity(&self) -> u64 {
        1 << self.tree_depth
    }

    /// Once this many signatures of an epoch are used up the federation
    /// starts using the next epoch's keys. The remaining half is a buffer for
    /// deposits that are still made to the old epoch's addresses.
    pub fn rotation_threshold(&self) -> u64 {
        self.capacity() / 2
    }

    /// Byte size of a compact signature made with one of the tree's leaves.
    pub fn stateful_signature_size(&self) -> usize {
        stateful_signature_size(self.tree_depth)
    }
}

/// The federation's key epochs as known to consensus, served to clients.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShrincsKeySets {
    /// The epoch whose keys new deposit addresses should commit to.
    pub active_epoch: u64,
    /// Every epoch for which all guardians have published a key.
    pub key_sets: BTreeMap<u64, KeySet>,
}

/// A SHRINCS signature, hex encoded in human readable formats.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ShrincsSignature(pub Vec<u8>);

impl fmt::Debug for ShrincsSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShrincsSignature({} bytes)", self.0.len())
    }
}

impl Serialize for ShrincsSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_lower_hex_string())
    }
}

impl<'de> Deserialize<'de> for ShrincsSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::from_hex(&String::deserialize(deserializer)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// How far a federation transaction has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ShrincsTxStatus {
    /// The guardians are still contributing their signatures.
    Unsigned,
    /// A threshold of guardians has signed and the transaction is being
    /// broadcast, but the federation does not consider it final yet.
    Signed,
    /// The transaction is buried deep enough for the federation to consider
    /// it final.
    Final,
}

/// An input of a federation transaction: the one-time key consensus assigned
/// to it, what every guardian signs to spend it and the signatures received
/// so far.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShrincsTxInputInfo {
    /// The key epoch the spent output's script commits to.
    pub epoch: u64,
    /// The leaf of every guardian's tree that signs this input, or `None` if
    /// the epoch is exhausted and the input is signed statelessly.
    pub leaf: Option<u64>,
    /// The value of the spent output.
    pub value: bitcoin::Amount,
    /// The tweak committed to by the spent output's leaf script.
    pub tweak: sha256::Hash,
    pub script_pubkey: ScriptBuf,
    pub leaf_script: ScriptBuf,
    /// The message every guardian signs for this input.
    pub sighash: TapSighash,
    /// The guardians' signatures. While the transaction is unsigned these
    /// are the shares ordered by consensus so far; afterwards they are read
    /// back from the witness, whose positions follow the keys in the leaf
    /// script.
    pub signatures: BTreeMap<PeerId, ShrincsSignature>,
}

/// A federation transaction along with everything that went into signing it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShrincsTxInfo {
    pub status: ShrincsTxStatus,
    /// The bitcoin transaction, carrying its witnesses once it is signed.
    pub tx: Transaction,
    /// The size the transaction's fee was paid for.
    pub vbytes: u64,
    pub fee: bitcoin::Amount,
    pub inputs: Vec<ShrincsTxInputInfo>,
}

/// How many one-time keys of every key epoch consensus has assigned.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShrincsLeafUsage {
    /// The epoch new change outputs and deposit addresses commit to.
    pub active_epoch: u64,
    /// The epoch the federation's current output commits to, once it has
    /// one.
    pub wallet_epoch: Option<u64>,
    /// The number of leaves assigned so far by key epoch. Epochs without an
    /// entry have not signed anything yet.
    pub assigned: BTreeMap<u64, u64>,
}

/// Byte size of a stateful SHRINCS signature of a balanced tree of the given
/// depth: indicator byte, randomizer, leaf index, WOTS+C signature and the
/// authentication path.
pub fn stateful_signature_size(tree_depth: u8) -> usize {
    let depth = usize::from(tree_depth);

    1 + 16 + depth.min(64).div_ceil(8) + 514 + 16 * depth
}

/// The single tapscript leaf locking a federation output:
///
/// `<tweak> OP_DROP <pk_1> OP_CHECKSHRINCS <pk_2> OP_CHECKSHRINCSADD ... <k>
/// OP_NUMEQUAL`
///
/// Hash-based keys cannot be tweaked, so the tweak that makes every output's
/// script unique is committed to as data instead.
pub fn leaf_script(pks: &KeySet, tweak: &sha256::Hash) -> ScriptBuf {
    let threshold =
        i64::try_from(pks.to_num_peers().threshold()).expect("Threshold is within range");

    let mut builder = Builder::new()
        .push_slice(tweak.to_byte_array())
        .push_opcode(OP_DROP);

    for (index, pk) in pks.values().enumerate() {
        let opcode = if index == 0 {
            OP_CHECKSHRINCS
        } else {
            OP_CHECKSHRINCSADD
        };

        builder = builder.push_slice(pk.0).push_opcode(Opcode::from(opcode));
    }

    builder
        .push_int(threshold)
        .push_opcode(OP_NUMEQUAL)
        .into_script()
}

fn leaf_hash(leaf_script: &Script) -> TapLeafHash {
    TapLeafHash::from_script(leaf_script, LeafVersion::TapScript)
}

/// The P2MR output script committing to the federation's leaf script. The
/// Merkle root of a single leaf script tree is the leaf hash itself.
pub fn script_pubkey(pks: &KeySet, tweak: &sha256::Hash) -> ScriptBuf {
    let program = WitnessProgram::new(
        WitnessVersion::V2,
        &leaf_hash(&leaf_script(pks, tweak)).to_byte_array(),
    )
    .expect("A 32 byte witness program is valid");

    ScriptBuf::new_witness_program(&program)
}

pub fn address(pks: &KeySet, tweak: &sha256::Hash, network: Network) -> Address {
    Address::from_script(&script_pubkey(pks, tweak), network)
        .expect("A witness program is a valid address")
}

/// Returns true if the script is a P2MR output.
pub fn is_p2mr(script_pubkey: &Script) -> bool {
    script_pubkey.witness_version() == Some(WitnessVersion::V2) && script_pubkey.len() == 34
}

/// The message a guardian signs to authorize spending the input at
/// `input_index`: the BIP 342 script path signature hash with the key version
/// of a SHRINCS signature check.
pub fn sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
    leaf_script: &Script,
) -> [u8; 32] {
    let mut message = Vec::new();

    SighashCache::new(tx)
        .taproot_encode_signing_data_to(
            &mut message,
            input_index,
            &Prevouts::All(prevouts),
            None,
            Some((leaf_hash(leaf_script), 0xFFFF_FFFF)),
            TapSighashType::Default,
        )
        .expect("We provide a prevout for every input");

    // The message ends in the tapscript extension: the leaf hash, the key
    // version and the four byte code separator position. Stock rust-bitcoin
    // hard codes the key version of a BIP 340 signature check.
    let key_version = message.len() - 5;

    assert_eq!(message[key_version], 0x00, "Unexpected sighash encoding");

    message[key_version] = KEY_VERSION;

    TapSighash::hash(&message).to_byte_array()
}

/// The witness spending a federation output. The signatures are given in the
/// order of the keys in the leaf script, with `None` for every guardian
/// that did not sign.
pub fn witness(leaf_script: &Script, signatures: &[Option<Vec<u8>>]) -> Witness {
    let mut witness = Witness::new();

    // The first key's signature check runs first and therefore pops the
    // topmost element, which is the last one pushed.
    for signature in signatures.iter().rev() {
        witness.push(signature.as_deref().unwrap_or_default());
    }

    witness.push(leaf_script.as_bytes());

    witness.push(CONTROL_BLOCK);

    witness
}

fn witness_element_weight(len: usize) -> u64 {
    (VarInt::from(len).size() + len) as u64
}

/// Total vbytes of a federation transaction spending inputs whose threshold
/// of signatures have the given byte sizes each.
pub fn tx_vbytes(pks: &KeySet, input_signature_sizes: &[usize], outputs: u64) -> u64 {
    let peers = pks.to_num_peers();

    let leaf_script_len = leaf_script(pks, &sha256::Hash::all_zeros()).len();

    let tx_overhead_weight = 4 * 4 // nVersion
        + 1 // SegWit marker
        + 1 // SegWit flag
        + 4 // up to 2 inputs
        + 4 // up to 2 outputs
        + 4 * 4; // nLockTime

    let input_weight = |signature_size: &usize| {
        32 * 4 // txid
            + 4 * 4 // vout
            + 4 // Script length
            + 4 * 4 // nSequence
            + 1 // Witness element count
            + peers.threshold() as u64 * witness_element_weight(*signature_size)
            + (peers.total() - peers.threshold()) as u64 // Empty signatures
            + witness_element_weight(leaf_script_len)
            + witness_element_weight(CONTROL_BLOCK.len())
    };

    let output_weight = 8 * 4 // nValue
        + 4 // scriptPubKey length
        + 34 * 4; // scriptPubKey

    weight_to_vbytes(
        tx_overhead_weight
            + input_signature_sizes.iter().map(input_weight).sum::<u64>()
            + outputs * output_weight,
    )
}
