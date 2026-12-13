#!/usr/bin/env bash
# Shared settings of the local SHRINCS regtest stack. Sourced by start.sh and
# stop.sh; every value can be overridden from the environment.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

export STACK_DIR="${STACK_DIR:-$REPO_ROOT/tmp/shrincs-stack}"
export BIN_DIR="${BIN_DIR:-$REPO_ROOT/target-nix/debug}"

# A bitcoind with HashCover (P2MR + OP_CHECKSHRINCS) support. Stock bitcoind
# does not relay spends of witness v2 outputs.
export HASHCOVER_BIN_DIR="${HASHCOVER_BIN_DIR:-$REPO_ROOT/../bitcoin-hashcover/build/bin}"

# The chain of the node: regtest, or signet for the public SHRINCSnet. On
# SHRINCSnet nobody mines for us, so the node wallet has to be funded from
# https://faucet.shrincsnet.com.
export BTC_CHAIN="${BTC_CHAIN:-regtest}"

# The block signer and a peer of SHRINCSnet, see https://shrincsnet.com.
export SHRINCSNET_CHALLENGE="512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae"
export SHRINCSNET_PEER="shrincsnet.com:38333"

export BTC_RPC_PORT="${BTC_RPC_PORT:-28443}"
export BTC_RPC_URL="http://bitcoin:bitcoin@127.0.0.1:$BTC_RPC_PORT"

export FED_SIZE="${FED_SIZE:-4}"
export FED_BASE_PORT="${FED_BASE_PORT:-18510}"
export SHRINCS_TREE_DEPTH="${SHRINCS_TREE_DEPTH:-4}"

export INSPECTOR_BIND="${INSPECTOR_BIND:-127.0.0.1:8480}"

btc_cli() {
  "$HASHCOVER_BIN_DIR/bitcoin-cli" "-$BTC_CHAIN" -rpcport="$BTC_RPC_PORT" \
    -rpcuser=bitcoin -rpcpassword=bitcoin -datadir="$STACK_DIR/bitcoind" "$@"
}

fm_cli() {
  "$BIN_DIR/fedimint-cli" --data-dir "$STACK_DIR/setup-cli" "$@"
}
