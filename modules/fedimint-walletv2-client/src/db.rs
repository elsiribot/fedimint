use fedimint_core::core::Account;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::{impl_db_lookup, impl_db_record};
use fedimint_walletv2_common::shrincs::KeySet;
use serde::Serialize;
use strum_macros::EnumIter;

#[repr(u8)]
#[derive(Clone, Debug, EnumIter)]
pub enum DbKeyPrefix {
    NextOutputIndex = 0x31,
    ValidAddressIndex = 0x32,
    ShrincsKeySet = 0x33,
}

impl std::fmt::Display for DbKeyPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// How far the scanner has walked the federation's output stream. The stream is
/// federation-wide and one sweep serves every account, so this is a single
/// cursor rather than one per account.
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct NextOutputIndexKey;

impl_db_record!(
    key = NextOutputIndexKey,
    value = u64,
    db_prefix = DbKeyPrefix::NextOutputIndex
);

/// Address indices whose derived script the federation can pay, split by the
/// key's leading [`Account`]. Iterating a federation's whole prefix yields
/// `(account, index)` pairs — exactly what the scanner's address map wants.
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ValidAddressIndexKey(pub Account, pub u64);

impl_db_record!(
    key = ValidAddressIndexKey,
    value = (),
    db_prefix = DbKeyPrefix::ValidAddressIndex
);

/// Every account's indices, in account order.
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ValidAddressIndexPrefix;

impl_db_lookup!(
    key = ValidAddressIndexKey,
    query_prefix = ValidAddressIndexPrefix
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ValidAddressIndexAccountPrefix(pub Account);

impl_db_lookup!(
    key = ValidAddressIndexKey,
    query_prefix = ValidAddressIndexAccountPrefix
);

/// The guardians' SHRINCS public keys of a key epoch that is not part of the
/// client configuration, as published by the federation.
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ShrincsKeySetKey(pub u64);

impl_db_record!(
    key = ShrincsKeySetKey,
    value = KeySet,
    db_prefix = DbKeyPrefix::ShrincsKeySet
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ShrincsKeySetPrefix;

impl_db_lookup!(key = ShrincsKeySetKey, query_prefix = ShrincsKeySetPrefix);
