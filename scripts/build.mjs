#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import dns from "node:dns/promises";
import {
  buildDesktop,
  buildMasqueOnlyConfig,
  buildMobileList,
  isIpAddress,
  parseWarpKey,
  parseWindscribeConf
} from "../src/core.js";

function usage() {
  console.error(`Usage:
  node scripts/build.mjs --warp <warp.json> --conf <ws1.conf> [--conf <ws2.conf>] [options]
  node scripts/build.mjs --warp <warp.json> --masque-only [options]

Options:
  --mode <h2|h3>         MASQUE transport ALPN (default: h2)
  --endpoint <host>      MASQUE Cloudflare endpoint (default: 162.159.198.2)
  --port <num>           MASQUE port (default: 443)
  --sni <host>           MASQUE TLS SNI (default: consumer-masque.cloudflareclient.com)
  --mtu <num>            Inner WireGuard MTU (default: 1200)
  --dns <ip,...>         DNS servers (default: 1.1.1.1)
  --finalmask            Enable fragment (h2) / noise (h3)
  --no-iran-direct       Disable Iran direct rules/DNS
  --no-block-quic        Disable UDP/443 block rule
  --no-v6                Disable IPv6 WARP tunnel address
  --desktop              Output single desktop config (first .conf) instead of mobile array
  --masque-only          Output MASQUE-only smoke test config (no Windscribe)
  --no-resolve           Do not resolve Windscribe endpoint hostname via system DNS
  --out <file>           Write output to file instead of stdout`);
}

const args = process.argv.slice(2);
let warpPath = "";
const confPaths = [];
let outPath = "";
let desktop = false;
let masqueOnly = false;
let resolveDns = true;
const opts = {};

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  const next = () => {
    if (i + 1 >= args.length) throw new Error(`Missing value for ${a}`);
    return args[++i];
  };
  switch (a) {
    case "--warp":
      warpPath = next();
      break;
    case "--conf":
      confPaths.push(next());
      break;
    case "--out":
      outPath = next();
      break;
    case "--mode":
      opts.mode = next();
      break;
    case "--endpoint":
      opts.masqueEndpoint = next();
      break;
    case "--port":
      opts.masquePort = Number(next());
      break;
    case "--sni":
      opts.sni = next();
      break;
    case "--mtu":
      opts.innerMtu = Number(next());
      break;
    case "--dns":
      opts.dns = next();
      break;
    case "--finalmask":
      opts.finalmask = true;
      break;
    case "--no-iran-direct":
      opts.iranDirect = false;
      break;
    case "--no-block-quic":
      opts.blockQuic = false;
      break;
    case "--no-v6":
      opts.includeV6 = false;
      break;
    case "--desktop":
      desktop = true;
      break;
    case "--masque-only":
      masqueOnly = true;
      break;
    case "--no-resolve":
      resolveDns = false;
      break;
    case "-h":
    case "--help":
      usage();
      process.exit(0);
    default:
      console.error(`Unknown option: ${a}`);
      usage();
      process.exit(1);
  }
}

if (!warpPath || (!masqueOnly && confPaths.length === 0)) {
  usage();
  process.exit(1);
}

const warp = parseWarpKey(fs.readFileSync(warpPath, "utf8"));

let result;
if (masqueOnly) {
  result = buildMasqueOnlyConfig(warp, opts);
} else {
  const wsList = [];
  for (const p of confPaths) {
    const ws = parseWindscribeConf(fs.readFileSync(p, "utf8"), path.basename(p));
    if (resolveDns && !isIpAddress(ws.host)) {
      try {
        const res = await dns.lookup(ws.host, { family: 4 });
        ws.resolvedIp = res.address;
      } catch (err) {
        console.error(`Warning: could not resolve ${ws.host}: ${err.message}`);
      }
    }
    wsList.push(ws);
  }
  result = desktop ? buildDesktop(warp, wsList[0], opts) : buildMobileList(warp, wsList, opts);
}

const json = JSON.stringify(result, null, 2) + "\n";
if (outPath) {
  fs.writeFileSync(outPath, json, "utf8");
} else {
  process.stdout.write(json);
}
