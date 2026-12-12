/// Set to 1/true to stop this guardian from scanning its mempool for pending
/// receives.
///
/// Enumerating a mempool costs one transaction fetch per mempool entry the
/// guardian has not already cached, which on a busy mainnet node is a large
/// burst of RPC work every time the cache is cold. A guardian that would rather
/// not pay for it can turn the mempool half of the pending view off and report
/// confirmations only, exactly as an esplora-backed guardian already does.
pub const FM_WALLETV2_DISABLE_MEMPOOL_SCAN_ENV: &str = "FM_WALLETV2_DISABLE_MEMPOOL_SCAN";

/// Set during config generation to create a federation whose wallet is
/// secured by experimental SHRINCS hash-based signatures. The value is the
/// depth of every guardian's tree of one-time keys. All guardians have to set
/// the same value.
pub const FM_WALLETV2_SHRINCS_TREE_DEPTH_ENV: &str = "FM_WALLETV2_SHRINCS_TREE_DEPTH";
