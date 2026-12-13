#!/usr/bin/env bash
# Starts a local regtest federation whose walletv2 module is secured by
# SHRINCS, and the inspector web wallet joined to it:
#
#   bitcoind (HashCover build) -> 4 x fedimintd -> fedimint-shrincs-inspector
#
# Everything runs detached and keeps running after this script returns. State
# lives in $STACK_DIR, so a second run restarts the same federation. Stop it
# with stop.sh; delete $STACK_DIR for a fresh federation.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

mkdir -p "$STACK_DIR"/{bitcoind,logs,pids,setup-cli,inspector}

running() {
  [[ -f "$STACK_DIR/pids/$1.pid" ]] && kill -0 "$(cat "$STACK_DIR/pids/$1.pid")" 2>/dev/null
}

# spawn <name> <command...>: run detached, log to logs/<name>.log
spawn() {
  local name="$1"
  shift

  if running "$name"; then
    echo "$name already running (pid $(cat "$STACK_DIR/pids/$name.pid"))"
    return
  fi

  setsid nohup "$@" >>"$STACK_DIR/logs/$name.log" 2>&1 </dev/null &
  echo $! >"$STACK_DIR/pids/$name.pid"
  echo "started $name (pid $!)"
}

for bin in "$HASHCOVER_BIN_DIR/bitcoind" "$BIN_DIR/fedimintd" "$BIN_DIR/fedimint-cli" \
  "$BIN_DIR/fedimint-shrincs-inspector"; do
  [[ -x "$bin" ]] || {
    echo "missing binary: $bin" >&2
    echo "build with: nix develop -c cargo build -p fedimintd -p fedimint-cli -p fedimint-shrincs-inspector" >&2
    exit 1
  }
done

# --- bitcoind ---------------------------------------------------------------

if [[ "$BTC_CHAIN" == signet ]]; then
  # HashCover activates at the height that is built in for this challenge.
  chain_args=(-signet "-signetchallenge=$SHRINCSNET_CHALLENGE" -signetblocktime=150
    -testactivationheight=p2mr@1 "-addnode=$SHRINCSNET_PEER" -fallbackfee=0.00001)
else
  # -acceptnonstdtxn=0 mirrors the relay policy of signet.
  chain_args=(-regtest -fallbackfee=0.0001 -acceptnonstdtxn=0
    -testactivationheight=p2mr@1 -testactivationheight=hashcover@1)
fi

spawn bitcoind "$HASHCOVER_BIN_DIR/bitcoind" "${chain_args[@]}" -server -listen=0 -txindex=1 \
  -rpcport="$BTC_RPC_PORT" -rpcuser=bitcoin -rpcpassword=bitcoin \
  -datadir="$STACK_DIR/bitcoind"

for _ in $(seq 60); do
  btc_cli getblockchaininfo >/dev/null 2>&1 && break
  sleep 1
done

btc_cli getblockchaininfo >/dev/null

# With a single wallet loaded, wallet RPCs need no wallet path in the URL.
if ! btc_cli listwallets | grep -q '"dev"'; then
  btc_cli loadwallet dev >/dev/null 2>&1 || btc_cli createwallet dev >/dev/null
fi

if [[ "$BTC_CHAIN" == signet ]]; then
  echo "waiting for the node to sync..."

  until [[ "$(btc_cli getblockchaininfo | jq .initialblockdownload)" == false ]]; do
    sleep 5
  done
fi

# Mature a coinbase so the node wallet can fund deposits.
if [[ "$BTC_CHAIN" == regtest ]] && (($(btc_cli getblockcount) < 110)); then
  btc_cli generatetoaddress 110 "$(btc_cli getnewaddress)" >/dev/null
fi

# --- guardians --------------------------------------------------------------

for peer in $(seq 0 $((FED_SIZE - 1))); do
  port=$((FED_BASE_PORT + peer * 10))

  # FM_IN_DEVIMINT selects the test timings: ten second sessions and one
  # second polling intervals. The SHRINCS tree depth is read during config
  # generation only and has to be the same for every guardian.
  spawn "fedimintd-$peer" env \
    FM_IN_DEVIMINT=1 \
    FM_DATA_DIR="$STACK_DIR/fedimintd-$peer" \
    FM_PASSWORD_API=pass \
    FM_PASSWORD_UI=pass \
    FM_BITCOIN_NETWORK="$BTC_CHAIN" \
    FM_BITCOIND_URL="$BTC_RPC_URL" \
    FM_BITCOIND_USERNAME=bitcoin \
    FM_BITCOIND_PASSWORD=bitcoin \
    FM_FORCE_BITCOIN_RPC_KIND=bitcoind \
    FM_FORCE_BITCOIN_RPC_URL="$BTC_RPC_URL" \
    FM_BIND_P2P="127.0.0.1:$port" \
    FM_BIND_API="127.0.0.1:$((port + 1))" \
    FM_BIND_UI="127.0.0.1:$((port + 2))" \
    FM_BIND_METRICS="127.0.0.1:$((port + 3))" \
    FM_P2P_URL="fedimint://127.0.0.1:$port" \
    FM_API_URL="ws://127.0.0.1:$((port + 1))" \
    FM_ENABLE_IROH=false \
    FM_IROH_NEXT_ENABLE=false \
    FM_ENABLE_MODULE_LNV2=0 \
    FM_WALLETV2_SHRINCS_TREE_DEPTH="$SHRINCS_TREE_DEPTH" \
    "$BIN_DIR/fedimintd"
done

INVITE_FILE="$STACK_DIR/fedimintd-0/invite-code"

if [[ ! -s "$INVITE_FILE" ]]; then
  echo "running distributed key generation..."

  setup() {
    local peer="$1"
    shift
    fm_cli --password pass admin setup "ws://127.0.0.1:$((FED_BASE_PORT + peer * 10 + 1))" "$@"
  }

  for peer in $(seq 0 $((FED_SIZE - 1))); do
    for _ in $(seq 60); do
      setup "$peer" status >/dev/null 2>&1 && break
      sleep 1
    done
  done

  declare -a infos

  infos[0]="$(setup 0 set-local-params "Guardian 0" --federation-name "SHRINCS $BTC_CHAIN" \
    --federation-size "$FED_SIZE" | jq -r .)"

  for peer in $(seq 1 $((FED_SIZE - 1))); do
    infos[peer]="$(setup "$peer" set-local-params "Guardian $peer" | jq -r .)"
  done

  for from in $(seq 0 $((FED_SIZE - 1))); do
    for to in $(seq 0 $((FED_SIZE - 1))); do
      [[ "$from" == "$to" ]] || setup "$to" add-peer "${infos[from]}" >/dev/null
    done
  done

  for peer in $(seq 0 $((FED_SIZE - 1))); do
    setup "$peer" start-dkg >/dev/null
  done

  for _ in $(seq 180); do
    [[ -s "$INVITE_FILE" ]] && break
    sleep 1
  done
fi

[[ -s "$INVITE_FILE" ]] || {
  echo "the federation did not come up, see $STACK_DIR/logs" >&2
  exit 1
}

# --- inspector --------------------------------------------------------------

spawn inspector env \
  FM_IN_DEVIMINT=1 \
  FM_INSPECTOR_BIND="$INSPECTOR_BIND" \
  FM_INSPECTOR_DATA_DIR="$STACK_DIR/inspector" \
  FM_INSPECTOR_INVITE_CODE="$(cat "$INVITE_FILE")" \
  FM_INSPECTOR_BITCOIND_URL="$BTC_RPC_URL" \
  "$BIN_DIR/fedimint-shrincs-inspector"

echo
echo "inspector:   http://$INSPECTOR_BIND"
echo "invite code: $(cat "$INVITE_FILE")"
echo "logs:        $STACK_DIR/logs"
echo "pids:        $STACK_DIR/pids"
