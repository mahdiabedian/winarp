export const DEFAULT_MASQUE_ENDPOINTS = [
  { value: "162.159.198.2", label: "Official Primary | 162.159.198.2" },
  { value: "162.159.199.2", label: "Official Backup | 162.159.199.2" },
  { value: "consumer-masque.cloudflareclient.com", label: "Domain | consumer-masque.cloudflareclient.com" }
];

export const DEFAULT_SNI = "consumer-masque.cloudflareclient.com";

export const DEFAULT_WARP_ENDPOINT_PUBKEY =
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";

export function pemBody(pem) {
  return String(pem || "")
    .replace(/-----[^-]+-----/g, "")
    .replace(/\s+/g, "")
    .trim();
}

export function ensureCidr(ip, defaultPrefix) {
  const s = String(ip || "").trim();
  if (!s) return "";
  return /\/\d+$/.test(s) ? s : `${s}/${defaultPrefix}`;
}

export function isIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  return m.slice(1).every((oct) => {
    const n = Number(oct);
    return n >= 0 && n <= 255 && String(n) === oct;
  });
}

export function isIpv6(host) {
  const bare = host.replace(/^\[|\]$/g, "");
  if (!bare.includes(":")) return false;
  return /^[0-9a-fA-F:]+(%[a-zA-Z0-9_.-]+)?$/.test(bare);
}

export function isIpAddress(host) {
  const h = String(host || "").trim();
  return isIpv4(h) || isIpv6(h);
}

export function formatHostPort(host, port) {
  const bare = String(host || "").trim().replace(/^\[|\]$/g, "");
  return bare.includes(":") ? `[${bare}]:${port}` : `${bare}:${port}`;
}

export function splitHostPort(endpoint) {
  const raw = String(endpoint || "").trim();
  if (!raw) throw new Error("Endpoint is empty.");

  let host = "";
  let portStr = "";

  if (raw.startsWith("[")) {
    const end = raw.indexOf("]");
    if (end === -1) throw new Error(`Invalid IPv6 Endpoint format: ${raw}`);
    host = raw.slice(1, end).trim();
    const rest = raw.slice(end + 1).trim();
    if (!rest.startsWith(":")) throw new Error(`Missing port in Endpoint: ${raw}`);
    portStr = rest.slice(1).trim();
  } else {
    const idx = raw.lastIndexOf(":");
    if (idx === -1) throw new Error(`Missing port in Endpoint: ${raw}`);
    host = raw.slice(0, idx).trim();
    portStr = raw.slice(idx + 1).trim();
  }

  if (!host) throw new Error(`Invalid Endpoint host: ${raw}`);
  if (!/^\d+$/.test(portStr)) throw new Error(`Invalid port: ${portStr}`);
  const port = Number(portStr);
  if (port < 1 || port > 65535) throw new Error(`Port must be between 1 and 65535: ${port}`);

  return { host, port };
}

export function parseWarpKey(input) {
  let rawObj = input;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) throw new Error("WARP key JSON is empty.");
    try {
      rawObj = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid WARP key JSON: ${err.message}`);
    }
  }

  if (!rawObj || typeof rawObj !== "object") {
    throw new Error("WARP key must be a JSON object.");
  }

  const cfg = rawObj.content && typeof rawObj.content === "object" && rawObj.content.private_key
    ? rawObj.content
    : rawObj;

  if (cfg.success === false || (cfg.error && !cfg.private_key)) {
    throw new Error(cfg.message || cfg.error || "API returned an error.");
  }

  const missing = ["private_key", "endpoint_pub_key", "ipv4"].filter((k) => !cfg[k] || !String(cfg[k]).trim());
  if (missing.length > 0) {
    throw new Error(`Missing required fields in WARP key: ${missing.join(", ")}`);
  }

  return {
    priv: pemBody(cfg.private_key),
    pub: pemBody(cfg.endpoint_pub_key),
    v4: String(cfg.ipv4).trim(),
    v6: cfg.ipv6 ? String(cfg.ipv6).trim() : "",
    endpointV4: cfg.endpoint_v4 ? String(cfg.endpoint_v4).trim() : "",
    endpointV6: cfg.endpoint_v6 ? String(cfg.endpoint_v6).trim() : "",
    id: cfg.id ? String(cfg.id).trim() : ""
  };
}

export function parseWarpPoolEntry(entry, fallbackPub = DEFAULT_WARP_ENDPOINT_PUBKEY) {
  if (!entry || typeof entry !== "object") {
    throw new Error("Pool entry must be an object.");
  }
  const priv = pemBody(entry.private_key_raw || entry.private_key || "");
  if (!priv) throw new Error("Pool entry missing private_key.");

  const addrs = String(entry.address || "")
    .split(",")
    .map((s) => s.trim().replace(/\/\d+$/, ""))
    .filter(Boolean);
  const v4 = addrs.find((a) => !a.includes(":")) || "";
  const v6 = addrs.find((a) => a.includes(":")) || "";
  if (!v4) throw new Error("Pool entry missing IPv4 address.");

  const pub = pemBody(entry.endpoint_pub_key || entry.endpoint_public_key || fallbackPub);
  if (!pub) throw new Error("Pool entry missing endpoint public key.");

  return {
    priv,
    pub,
    v4,
    v6,
    endpointV4: entry.endpoint ? String(entry.endpoint).replace(/:\d+$/, "") : "",
    endpointV6: "",
    id: entry.id ? String(entry.id).trim() : ""
  };
}

export function parseWindscribeConf(text, filename = "") {
  const raw = String(text || "");
  if (!raw.trim()) throw new Error("Windscribe config is empty.");

  let section = "";
  const iface = {};
  const peer = {};

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;

    const secMatch = /^\[([^\]]+)\]$/.exec(line);
    if (secMatch) {
      section = secMatch[1].trim().toLowerCase();
      continue;
    }

    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;

    const key = line.slice(0, eqIdx).trim().toLowerCase();
    const val = line.slice(eqIdx + 1).trim();

    if (section === "interface") {
      iface[key] = val;
    } else if (section === "peer") {
      peer[key] = val;
    }
  }

  if (!iface.privatekey) throw new Error("Missing PrivateKey in [Interface].");
  if (!peer.publickey) throw new Error("Missing PublicKey in [Peer].");
  if (!peer.endpoint) throw new Error("Missing Endpoint in [Peer].");

  const { host, port } = splitHostPort(peer.endpoint);
  const splitCsv = (v) =>
    v ? v.split(",").map((s) => s.trim()).filter(Boolean) : [];

  const address = splitCsv(iface.address);
  const dns = splitCsv(iface.dns);
  const allowedIPs = splitCsv(peer.allowedips);

  const baseFile = String(filename || "")
    .split(/[\\/]/)
    .pop()
    .replace(/\.(conf|txt)$/i, "")
    .trim();

  const name = baseFile || host;

  return {
    name,
    privateKey: iface.privatekey,
    address: address.length ? address : ["10.0.0.2/32"],
    dns,
    publicKey: peer.publickey,
    presharedKey: peer.presharedkey || "",
    allowedIPs,
    endpoint: formatHostPort(host, port),
    host,
    port,
    resolvedIp: isIpAddress(host) ? host.replace(/^\[|\]$/g, "") : ""
  };
}

export function buildMasqueOutbound(warp, opts = {}, tag = "warp") {
  const mode = opts.mode === "h3" ? "h3" : "h2";
  const endpoint = String(opts.masqueEndpoint || "162.159.198.2").trim();
  const port = Number(opts.masquePort || 443);
  const sni = String(opts.sni || DEFAULT_SNI).trim() || DEFAULT_SNI;
  const includeV6 = opts.includeV6 !== false;

  const address = [ensureCidr(warp.v4, 32)];
  if (includeV6 && warp.v6) {
    address.push(ensureCidr(warp.v6, 128));
  }

  const rawRemoteDns = Array.isArray(opts.remoteDNS)
    ? opts.remoteDNS
    : String(opts.remoteDNS || opts.dns || "1.1.1.1")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
  const remoteDNS = rawRemoteDns.filter((d) => isIpAddress(d));
  if (remoteDNS.length === 0) remoteDNS.push("1.1.1.1");

  const streamSettings = {
    method: "masque",
    masqueSettings: {
      warp: {
        privateKey: warp.priv,
        publicKey: warp.pub,
        address
      }
    },
    security: "tls",
    tlsSettings: {
      serverName: sni,
      alpn: [mode]
    }
  };

  if (opts.finalmask) {
    streamSettings.finalmask =
      mode === "h2"
        ? {
            tcp: [
              {
                type: "fragment",
                settings: {
                  packets: "tlshello",
                  lengths: ["100-200"],
                  delays: ["10-20"]
                }
              }
            ]
          }
        : {
            udp: [
              {
                type: "noise",
                settings: {
                  reset: "10-30",
                  noise: [
                    {
                      type: "exp",
                      packet: "<b 0d0a0d0a><t><r 24>"
                    }
                  ]
                }
              }
            ]
          };
  }

  return {
    tag,
    protocol: "masque",
    settings: {
      address: endpoint,
      port,
      remoteDNS
    },
    streamSettings
  };
}

function buildDnsAndRouting(opts, wsDns = []) {
  const iranDirect = opts.iranDirect !== false;
  const blockQuic = opts.blockQuic !== false;

  let dnsList = [];
  if (opts.useWsDns && wsDns.length > 0) {
    dnsList = wsDns.slice();
  } else {
    dnsList = String(opts.dns || "1.1.1.1")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (dnsList.length === 0) dnsList = ["1.1.1.1"];

  const servers = iranDirect
    ? [
        {
          address: "localhost",
          domains: ["geosite:category-ir", "domain:ir"],
          skipFallback: true
        },
        ...dnsList
      ]
    : dnsList;

  const rules = [];
  if (blockQuic) {
    rules.push({
      type: "field",
      network: "udp",
      port: "443",
      outboundTag: "block"
    });
  }
  rules.push(
    { type: "field", ip: ["geoip:private"], outboundTag: "direct" },
    { type: "field", domain: ["geosite:private"], outboundTag: "direct" }
  );
  if (iranDirect) {
    rules.push(
      { type: "field", domain: ["domain:ir", "geosite:category-ir"], outboundTag: "direct" },
      { type: "field", ip: ["geoip:ir"], outboundTag: "direct" }
    );
  }
  rules.push({
    type: "field",
    network: "tcp,udp",
    outboundTag: "proxy"
  });

  return {
    dns: { servers },
    routing: {
      domainStrategy: "AsIs",
      rules
    }
  };
}

function defaultInbounds() {
  return [
    {
      tag: "socks",
      listen: "127.0.0.1",
      port: 10808,
      protocol: "socks",
      settings: { auth: "noauth", udp: true },
      sniffing: { enabled: true, destOverride: ["http", "tls", "quic"] }
    },
    {
      tag: "http",
      listen: "127.0.0.1",
      port: 10809,
      protocol: "http",
      settings: {}
    }
  ];
}

export function buildXrayConfig({ warp, ws, opts = {} }) {
  if (!warp) throw new Error("WARP key is not set.");
  if (!ws) throw new Error("Windscribe config is not set.");

  const innerHost = (ws.resolvedIp || ws.host || "").trim();
  const peer = {
    publicKey: ws.publicKey,
    endpoint: formatHostPort(innerHost, ws.port),
    keepAlive: 25
  };
  if (ws.presharedKey) peer.preSharedKey = ws.presharedKey;
  if (ws.allowedIPs && ws.allowedIPs.length > 0) peer.allowedIPs = ws.allowedIPs;

  const innerMtu = Number(opts.innerMtu || 1200);
  const wgOutbound = {
    tag: "proxy",
    protocol: "wireguard",
    settings: {
      secretKey: ws.privateKey,
      address: ws.address && ws.address.length > 0 ? ws.address : ["10.0.0.2/32"],
      peers: [peer],
      mtu: innerMtu,
      noKernelTun: true
    },
    streamSettings: {
      sockopt: {
        dialerProxy: "warp"
      }
    }
  };

  const masqueOutbound = buildMasqueOutbound(warp, opts, "warp");
  const { dns, routing } = buildDnsAndRouting(opts, ws.dns || []);

  return {
    remarks: `WS ${ws.name} via WARP`,
    log: { loglevel: "warning" },
    inbounds: defaultInbounds(),
    dns,
    outbounds: [
      wgOutbound,
      masqueOutbound,
      { tag: "direct", protocol: "freedom" },
      { tag: "block", protocol: "blackhole" }
    ],
    routing
  };
}

export function buildMobileList(warp, wsList, opts = {}) {
  if (!Array.isArray(wsList) || wsList.length === 0) {
    throw new Error("At least one Windscribe config is required.");
  }
  return wsList.map((ws) => buildXrayConfig({ warp, ws, opts }));
}

export function buildDesktop(warp, ws, opts = {}) {
  return buildXrayConfig({ warp, ws, opts });
}

export function buildMasqueOnlyConfig(warp, opts = {}) {
  if (!warp) throw new Error("WARP key is not set.");
  const masqueOutbound = buildMasqueOutbound(warp, opts, "proxy");
  const { dns, routing } = buildDnsAndRouting(opts, []);
  return {
    remarks: `WARP MASQUE (${opts.mode === "h3" ? "h3" : "h2"})`,
    log: { loglevel: "warning" },
    inbounds: defaultInbounds(),
    dns,
    outbounds: [
      masqueOutbound,
      { tag: "direct", protocol: "freedom" },
      { tag: "block", protocol: "blackhole" }
    ],
    routing
  };
}
