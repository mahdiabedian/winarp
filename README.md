# WinARP

Static **Xray-core / sing-box** config generator that chains **Cloudflare WARP MASQUE** (outer circumvention layer) to **Windscribe WireGuard** (inner layer and final exit IP), with exports for **v2rayNG / Happ / v2rayN**, **Throne**, and **Hiddify**.

Live Web App (English / فارسی): **https://mahdiabedian.github.io/winarp/**

## How It Works

1. Traffic first connects to Cloudflare edge via **MASQUE** (`h2` over TLS/TCP by default for stability, or optional `h3` over HTTP/3 QUIC) so network filters only see standard HTTPS/QUIC traffic to Cloudflare.
2. Your **Windscribe Pro** WireGuard outbound (`proxy`) tunnels through the MASQUE outbound (`warp`) using Xray's `streamSettings.sockopt.dialerProxy`.
3. Your final exit IP is your chosen Windscribe server, not Cloudflare.

> **Security note:** Everything runs locally in your browser/CLI. WinARP never asks for your Windscribe password or calls Windscribe APIs. The generated JSON contains your WARP and Windscribe private keys—never share it publicly.

## Prerequisites

- A **Windscribe Pro** (or Build-a-Plan) account to download WireGuard `.conf` file(s) from the [Windscribe WireGuard Config Generator](https://windscribe.com/getconfig/wireguard).
- One of these supported clients:
  - **Xray-core v26.x+** (e.g. recent v2rayNG, Happ, or v2rayN)
  - **Throne** (Desktop: clean Xray array imported natively as `Custom Xray Config`; Android: `throne://add/...` sing-box `fullconfig` links)
  - **Hiddify** (v5.5.5+ with `masque` outbound + `wireguard` endpoint support)

## WARP Registration Setup

Browsers cannot call `api.cloudflareclient.com` directly because Cloudflare's registration endpoint does not send CORS headers. To enable one-click in-browser registration, deploy [`worker/worker.js`](worker/README.md) to your own free Cloudflare Worker.

Alternatively, register a WARP MASQUE key locally with Node.js (v20+):

```bash
node scripts/register.mjs > warp.secret.json
```

Then upload or paste the generated JSON into the web UI.

## Local Web UI

Because the app uses ES modules, serve the directory over HTTP:

```bash
python3 -m http.server 8080
```

Then open `http://localhost:8080`.

## CLI Usage & End-to-End Test

Generate configs for Xray (`xray-mobile`, `xray-desktop`, `throne-pc`), `throne` (Android sing-box links), or `hiddify`:

```bash
node scripts/build.mjs --warp warp.secret.json --conf Germany.conf --format throne --endpoint-preset rnd4 --port random --out throne.txt
```

Test the live chain on Linux with an Xray binary:

```bash
./scripts/test-chain.sh warp.secret.json Germany.conf /path/to/xray h2
```

## Unit Tests

```bash
node --test tests/
```
