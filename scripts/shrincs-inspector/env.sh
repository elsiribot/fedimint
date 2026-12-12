#!/usr/bin/env bash
# Shared settings of the local SHRINCS regtest stack. Sourced by start.sh and
# stop.sh; every value can be overridden from the environment.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

export STACK_DIR="${STACK_DIR:-$REPO_ROOT/tmp/shrincs-stack}"
export BIN_DIR="${BIN_DIR:-$REPO_ROOT/target-nix/debug}"

# A bitcoind with HashCover (P2MR + OP_CHECKSHRINCS) support. Stock bitcoind
# does not relay spends of witness v2 outputs.
export HASHCOVER_BIN_DIR="${HASHCOVER_BIN_DIR:-$REPO_ROOT/../bitcoin-hashcover/build/bin}"

export BTC_RPC_PORT="${BTC_RPC_PORT:-28443}"
export BTC_RPC_URL="http://bitcoin:bitcoin@127.0.0.1:$BTC_RPC_PORT"

export FED_SIZE="${FED_SIZE:-4}"
export FED_BASE_PORT="${FED_BASE_PORT:-18510}"
export SHRINCS_TREE_DEPTH="${SHRINCS_TREE_DEPTH:-4}"

export INSPECTOR_BIND="${INSPECTOR_BIND:-127.0.0.1:8480}"

btc_cli() {
  "$HASHCOVER_BIN_DIR/bitcoin-cli" -regtest -rpcport="$BTC_RPC_PORT" \
    -rpcuser=bitcoin -rpcpassword=bitcoin -datadir="$STACK_DIR/bitcoind" "$@"
}

fm_cli() {
  "$BIN_DIR/fedimint-cli" --data-dir "$STACK_DIR/setup-cli" "$@"
}
