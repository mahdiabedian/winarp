#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <warp.json> <windscribe.conf> [xray-binary] [h2|h3]" >&2
  exit 1
fi

WARP_JSON="$1"
WS_CONF="$2"
XRAY_BIN="${3:-xray}"
MODE="${4:-h2}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_CFG="$(mktemp /tmp/winarp-chain-XXXXXX.json)"
XRAY_PID=""

cleanup() {
  if [[ -n "$XRAY_PID" ]] && kill -0 "$XRAY_PID" 2>/dev/null; then
    kill "$XRAY_PID" 2>/dev/null || true
    wait "$XRAY_PID" 2>/dev/null || true
  fi
  rm -f "$TMP_CFG"
}
trap cleanup EXIT

node "$ROOT_DIR/scripts/build.mjs" \
  --warp "$WARP_JSON" \
  --conf "$WS_CONF" \
  --mode "$MODE" \
  --desktop \
  --no-iran-direct \
  --out "$TMP_CFG"

"$XRAY_BIN" run -test -c "$TMP_CFG"

"$XRAY_BIN" run -c "$TMP_CFG" >/tmp/winarp-xray.log 2>&1 &
XRAY_PID=$!

# Wait for SOCKS port 10808
for _ in $(seq 1 30); do
  if ! kill -0 "$XRAY_PID" 2>/dev/null; then
    echo "Xray exited early:" >&2
    cat /tmp/winarp-xray.log >&2
    exit 1
  fi
  if curl -s --max-time 2 -x socks5h://127.0.0.1:10808 https://ipinfo.io/ip >/tmp/winarp-ip.txt 2>/dev/null; then
    echo "Exit IP via Windscribe over WARP-MASQUE ($MODE): $(cat /tmp/winarp-ip.txt)"
    exit 0
  fi
  sleep 1
done

echo "Timed out waiting for SOCKS5 tunnel. Xray log:" >&2
cat /tmp/winarp-xray.log >&2
exit 1
