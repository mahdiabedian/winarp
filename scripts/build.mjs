#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import dns from "node:dns/promises";
import {
  buildDesktop,
  buildHiddifyConfig,
  buildMasqueOnlyConfig,
  buildMobileList,
  buildThroneConfig,
  buildThroneXrayConfig,
  generateMasqueEndpoints,
  isIpAddress,
  parseWarpKey,
  parseWindscribeConf
} from "../src/core.js";

function usage() {
  console.error(`Usage:
  node scripts/build.mjs --warp <warp.json> --conf <ws1.conf> [--conf <ws2.conf>] [options]
  node scripts/build.mjs --warp <warp.json> --masque-only [options]

Options:
  --mode <h2|h3>                 MASQUE transport ALPN (default: h2)
  --endpoint <host>              Fixed MASQUE Cloudflare endpoint (default: 162.159.198.2)
  --endpoint-preset <name>       rnd4|rnd6|rnd|official4|official6|backup
  --port <num|random>            MASQUE port or "random" (default: 443)
  --variants <num>               Profiles per Windscribe .conf (default: 1)
  --sni <host>                   MASQUE TLS SNI (default: consumer-masque.cloudflareclient.com)
  --rotate-sni                   Rotate SNI across generated profiles
  --mtu <num>                    Inner WireGuard MTU (default: 1200)
  --dns <ip,...>                 DNS servers (default: 1.1.1.1)
  --finalmask                    Enable fragment (h2) / noise (h3)
  --no-iran-direct               Disable Iran direct rules/DNS
  --no-block-quic                Disable UDP/443 block rule
  --no-v6                        Disable IPv6 WARP tunnel address
  --format <name>                xray-mobile (default)|xray-desktop|throne-pc|throne|hiddify
  --desktop                      Alias for --format xray-desktop
  --masque-only                  Output MASQUE-only smoke test config (no Windscribe)
  --no-resolve                   Do not resolve Windscribe endpoint hostname via system DNS
  --out <file>                   Write output to file instead of stdout`);
}

const args = process.argv.slice(2);
let warpPath = "";
const confPaths = [];
let outPath = "";
let format = "xray-mobile";
let masqueOnly = false;
let resolveDns = true;
let endpointPreset = "";
let portArg = "443";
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
    case "--endpoint-preset":
      endpointPreset = next();
      break;
    case "--port":
      portArg = next();
      if (portArg !== "random") opts.masquePort = Number(portArg);
      break;
    case "--variants":
      opts.variantsPerLocation = Number(next());
      break;
    case "--sni":
      opts.sni = next();
      break;
    case "--rotate-sni":
      opts.rotateSni = true;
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
    case "--format":
      format = next();
      break;
    case "--desktop":
      format = "xray-desktop";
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

const applyPreset = (count) => {
  if (!endpointPreset && portArg !== "random") return;
  const generated = generateMasqueEndpoints({
    preset: endpointPreset || (opts.masqueEndpoint ? "custom" : "rnd4"),
    count,
    portMode: portArg,
    customText: opts.masqueEndpoint || ""
  });
  opts.endpointList = generated;
  opts.masqueEndpoint = generated[0].server;
  opts.masquePort = generated[0].port;
};

let result;
if (masqueOnly) {
  applyPreset(1);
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
  const variants = Math.max(1, Number(opts.variantsPerLocation) || 1);
  applyPreset(format === "xray-desktop" ? 1 : wsList.length * variants);
  if (format === "xray-desktop") {
    result = buildDesktop(warp, wsList[0], opts);
  } else if (format === "throne-pc") {
    result = buildThroneXrayConfig(warp, wsList, opts);
  } else if (format === "throne") {
    result = buildThroneConfig(warp, wsList, opts);
  } else if (format === "hiddify") {
    result = buildHiddifyConfig(warp, wsList, opts);
  } else if (format === "xray-mobile") {
    result = buildMobileList(warp, wsList, opts);
  } else {
    throw new Error(`Unknown format: ${format}`);
  }
}

const outText =
  typeof result === "string"
    ? result + (result.endsWith("\n") ? "" : "\n")
    : JSON.stringify(result, null, 2) + "\n";
if (outPath) {
  fs.writeFileSync(outPath, outText, "utf8");
} else {
  process.stdout.write(outText);
}
