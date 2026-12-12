#!/usr/bin/env bash
# Stops the stack started by start.sh by the PIDs it recorded. State is kept.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

stop() {
  local file="$STACK_DIR/pids/$1.pid"

  [[ -f "$file" ]] || return 0

  local pid
  pid="$(cat "$file")"

  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid"

    for _ in $(seq 30); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done

    kill -0 "$pid" 2>/dev/null && kill -9 "$pid"

    echo "stopped $1 (pid $pid)"
  fi

  rm -f "$file"
}

stop inspector

for peer in $(seq 0 $((FED_SIZE - 1))); do
  stop "fedimintd-$peer"
done

stop bitcoind
