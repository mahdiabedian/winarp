export const DEFAULT_MASQUE_ENDPOINTS = [
  { value: "162.159.198.2", label: "Official Primary | 162.159.198.2" },
  { value: "162.159.199.2", label: "Official Backup | 162.159.199.2" },
  { value: "consumer-masque.cloudflareclient.com", label: "Domain | consumer-masque.cloudflareclient.com" }
];

export const DEFAULT_SNI = "consumer-masque.cloudflareclient.com";

export const MASQUE_PORTS = [443, 8095, 1701, 500, 4500];

export const MASQUE_SNI_PRESETS = [
  "tgju.org",
  "www.speedtest.net",
  "cdn.jsdelivr.net",
  "repo.steampowered.com",
  "store.steampowered.com",
  "www.apple.com",
  "www.microsoft.com",
  "speed.cloudflare.com",
  "cdnjs.cloudflare.com",
  "www.cloudflare.com",
  "consumer-masque.cloudflareclient.com"
];

export const BACKUP_MASQUE_ENDPOINTS = [
  "masque1.bestcf.eu.cc",
  "masque2.bestcf.eu.cc",
  "masque3.bestcf.eu.cc",
  "masque4.bestcf.eu.cc"
];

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

function resolveFingerprint(fp) {
  if (fp === "" || fp === "none" || fp === false) return "";
  return String(fp || "chrome").trim();
}

export function buildMasqueOutbound(warp, opts = {}, tag = "warp") {
  const mode = opts.mode === "h3" ? "h3" : "h2";
  const endpoint = String(opts.masqueEndpoint || "162.159.198.2").trim();
  const port = Number(opts.masquePort || 443);
  const sni = String(opts.sni || DEFAULT_SNI).trim() || DEFAULT_SNI;
  const includeV6 = opts.includeV6 !== false;
  const fingerprint = resolveFingerprint(opts.fingerprint);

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

  const tlsSettings = {
    serverName: sni,
    alpn: [mode]
  };
  if (mode === "h2" && fingerprint) {
    tlsSettings.fingerprint = fingerprint;
  }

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
    tlsSettings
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
                  lengths: ["10-30"],
                  delays: ["2-10"]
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

function buildWireguardProxyOutbound({ ws, innerMtu = 1200, dialerProxy = "warp" }) {
  const innerHost = (ws.resolvedIp || ws.host || "").trim();
  const peer = {
    publicKey: ws.publicKey,
    endpoint: formatHostPort(innerHost, ws.port),
    keepAlive: 25
  };
  if (ws.presharedKey) peer.preSharedKey = ws.presharedKey;
  if (ws.allowedIPs && ws.allowedIPs.length > 0) peer.allowedIPs = ws.allowedIPs;

  return {
    tag: "proxy",
    protocol: "wireguard",
    settings: {
      secretKey: ws.privateKey,
      address: ws.address && ws.address.length > 0 ? ws.address : ["10.0.0.2/32"],
      peers: [peer],
      mtu: Number(innerMtu || 1200),
      noKernelTun: true
    },
    streamSettings: {
      sockopt: {
        dialerProxy
      }
    }
  };
}

export function parseVlessLink(input) {
  const lines = String(input || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const raw = lines.find((l) => /^vless:\/\//i.test(l));
  if (!raw) throw new Error("No vless:// link found.");

  let url;
  try {
    url = new URL(raw);
  } catch (err) {
    throw new Error(`Invalid VLESS URL: ${err.message}`);
  }
  if (url.protocol.toLowerCase() !== "vless:") {
    throw new Error("Link must start with vless://.");
  }

  const uuid = decodeURIComponent(url.username || "").trim();
  if (!uuid) throw new Error("VLESS link is missing UUID.");

  const host = decodeURIComponent(url.hostname || "")
    .trim()
    .replace(/^\[|\]$/g, "");
  if (!host) throw new Error("VLESS link is missing server host.");

  const port = url.port ? Number(url.port) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid VLESS port: ${url.port}`);
  }

  const qMap = new Map();
  for (const [k, v] of url.searchParams.entries()) {
    const lk = k.toLowerCase();
    if (!qMap.has(lk)) qMap.set(lk, v);
  }
  const q = (name) => (qMap.get(name.toLowerCase()) || "").trim();

  const rawType = (q("type") || "tcp").toLowerCase();
  const type = rawType === "raw" ? "tcp" : rawType === "websocket" ? "ws" : rawType === "splithttp" ? "xhttp" : rawType;

  const rawSec = (q("security") || "none").toLowerCase();
  const security = rawSec === "tls" || rawSec === "reality" ? rawSec : "none";

  const rawFlow = q("flow");
  const flow = rawFlow.toLowerCase() === "none" ? "" : rawFlow;

  const encryption = q("encryption") || "none";
  const sni = q("sni") || q("serverName");
  const fp = q("fp") || q("fingerprint");
  const alpn = q("alpn")
    ? q("alpn")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
  const allowInsecure = ["1", "true", "yes"].includes((q("allowInsecure") || q("insecure")).toLowerCase());

  const pbk = q("pbk");
  const sid = q("sid");
  const spx = q("spx");
  if (security === "reality" && !pbk) {
    throw new Error("VLESS REALITY link is missing public key (pbk).");
  }

  const hostHeader = q("host");
  const path = q("path");
  const headerType = q("headerType");
  const serviceName = q("serviceName");
  const authority = q("authority");
  const mode = q("mode");
  const packetEncoding = q("packetEncoding");

  let extra = null;
  const rawExtra = q("extra");
  if (rawExtra) {
    try {
      extra = JSON.parse(rawExtra);
    } catch (err) {
      throw new Error(`Invalid VLESS xhttp extra JSON: ${err.message}`);
    }
  }

  const remark = url.hash ? decodeURIComponent(url.hash.slice(1)).trim() : "";

  return {
    uuid,
    host,
    port,
    encryption,
    flow,
    type,
    security,
    sni,
    fp,
    alpn,
    allowInsecure,
    pbk,
    sid,
    spx,
    hostHeader,
    path,
    headerType,
    serviceName,
    authority,
    mode,
    extra,
    packetEncoding,
    remark: remark || host
  };
}

export function buildXrayVlessOutbound(vless, opts = {}, tag = "outer") {
  const user = {
    id: vless.uuid,
    encryption: vless.encryption || "none"
  };
  if (vless.flow && vless.type === "tcp" && (vless.security === "tls" || vless.security === "reality")) {
    user.flow = vless.flow;
  }

  const streamSettings = {
    network: vless.type,
    security: vless.security
  };

  if (vless.type === "tcp" && vless.headerType === "http") {
    const headers = vless.hostHeader ? { Host: [vless.hostHeader] } : undefined;
    streamSettings.tcpSettings = {
      header: {
        type: "http",
        request: {
          path: [vless.path || "/"],
          ...(headers ? { headers } : {})
        }
      }
    };
  } else if (vless.type === "ws") {
    streamSettings.wsSettings = {
      path: vless.path || "/"
    };
    if (vless.hostHeader) streamSettings.wsSettings.host = vless.hostHeader;
  } else if (vless.type === "httpupgrade") {
    streamSettings.httpupgradeSettings = {
      path: vless.path || "/"
    };
    if (vless.hostHeader) streamSettings.httpupgradeSettings.host = vless.hostHeader;
  } else if (vless.type === "grpc") {
    streamSettings.grpcSettings = {
      serviceName: vless.serviceName || ""
    };
    if (vless.authority) streamSettings.grpcSettings.authority = vless.authority;
    if (vless.mode === "multi") streamSettings.grpcSettings.multiMode = true;
  } else if (vless.type === "xhttp") {
    streamSettings.xhttpSettings = {
      path: vless.path || "/",
      mode: vless.mode || "auto"
    };
    if (vless.hostHeader) streamSettings.xhttpSettings.host = vless.hostHeader;
    if (vless.extra) streamSettings.xhttpSettings.extra = vless.extra;
  }

  const fallbackFp = resolveFingerprint(opts.fingerprint);
  if (vless.security === "tls") {
    const fp = vless.fp || fallbackFp;
    const tlsSettings = {
      serverName: vless.sni || vless.hostHeader || vless.host
    };
    if (fp) tlsSettings.fingerprint = fp;
    if (vless.alpn?.length) tlsSettings.alpn = vless.alpn;
    if (vless.allowInsecure) tlsSettings.allowInsecure = true;
    streamSettings.tlsSettings = tlsSettings;
    if (opts.finalmask) {
      streamSettings.finalmask = {
        tcp: [
          {
            type: "fragment",
            settings: {
              packets: "tlshello",
              lengths: ["10-30"],
              delays: ["2-10"]
            }
          }
        ]
      };
    }
  } else if (vless.security === "reality") {
    streamSettings.realitySettings = {
      serverName: vless.sni || vless.host,
      fingerprint: vless.fp || fallbackFp || "chrome",
      publicKey: vless.pbk,
      shortId: vless.sid || "",
      spiderX: vless.spx || "/"
    };
  }

  return {
    tag,
    protocol: "vless",
    settings: {
      vnext: [
        {
          address: vless.host,
          port: Number(vless.port),
          users: [user]
        }
      ]
    },
    streamSettings
  };
}

export function buildSingboxVlessOutbound(vless, opts = {}, tag = "outer-0 §hide§") {
  if (vless.type === "xhttp") {
    throw new Error(
      "Hiddify (sing-box) does not support VLESS xhttp transport. Use v2rayNG / Throne, or a tcp/ws/grpc/httpupgrade VLESS link."
    );
  }

  const out = {
    type: "vless",
    tag,
    server: vless.host,
    server_port: Number(vless.port),
    uuid: vless.uuid,
    packet_encoding: vless.packetEncoding || "xudp"
  };

  if (vless.flow && vless.type === "tcp" && (vless.security === "tls" || vless.security === "reality")) {
    out.flow = vless.flow === "xtls-rprx-vision-udp443" ? "xtls-rprx-vision" : vless.flow;
  }

  const fallbackFp = resolveFingerprint(opts.fingerprint);
  if (vless.security === "tls" || vless.security === "reality") {
    const tls = {
      enabled: true,
      server_name: vless.sni || (vless.security === "tls" ? vless.hostHeader : "") || vless.host
    };
    const fp = vless.fp || fallbackFp || (vless.security === "reality" ? "chrome" : "");
    if (fp) {
      tls.utls = { enabled: true, fingerprint: fp };
    }
    if (vless.security === "tls") {
      if (vless.alpn?.length) tls.alpn = vless.alpn;
      if (vless.allowInsecure) tls.insecure = true;
      if (opts.finalmask) tls.fragment = true;
    } else {
      tls.reality = {
        enabled: true,
        public_key: vless.pbk,
        short_id: vless.sid || ""
      };
    }
    out.tls = tls;
  }

  if (vless.type === "ws") {
    out.transport = {
      type: "ws",
      path: vless.path || "/"
    };
    if (vless.hostHeader) {
      out.transport.headers = { Host: vless.hostHeader };
    }
  } else if (vless.type === "httpupgrade") {
    out.transport = {
      type: "httpupgrade",
      path: vless.path || "/"
    };
    if (vless.hostHeader) {
      out.transport.host = vless.hostHeader;
    }
  } else if (vless.type === "grpc") {
    out.transport = {
      type: "grpc",
      service_name: vless.serviceName || ""
    };
  }

  return out;
}

export function buildXrayConfig({ warp, ws, opts = {} }) {
  if (!warp) throw new Error("WARP key is not set.");
  if (!ws) throw new Error("Windscribe config is not set.");

  const wgOutbound = buildWireguardProxyOutbound({
    ws,
    innerMtu: opts.innerMtu,
    dialerProxy: "warp"
  });

  const masqueOutbound = buildMasqueOutbound(warp, opts, "warp");
  const { dns, routing } = buildDnsAndRouting(opts, ws.dns || []);

  return {
    remarks: opts.remarks || `WS ${ws.name} via WARP`,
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

export function buildVlessXrayConfig({ vless, ws, opts = {} }) {
  if (!vless) throw new Error("VLESS link is not set.");
  if (!ws) throw new Error("Windscribe config is not set.");

  const wgOutbound = buildWireguardProxyOutbound({
    ws,
    innerMtu: opts.innerMtu,
    dialerProxy: "outer"
  });
  const vlessOutbound = buildXrayVlessOutbound(vless, opts, "outer");
  const { dns, routing } = buildDnsAndRouting(opts, ws.dns || []);

  return {
    remarks: opts.remarks || `WS ${ws.name} via VLESS`,
    log: { loglevel: "warning" },
    inbounds: defaultInbounds(),
    dns,
    outbounds: [
      wgOutbound,
      vlessOutbound,
      { tag: "direct", protocol: "freedom" },
      { tag: "block", protocol: "blackhole" }
    ],
    routing
  };
}

export function buildVlessMobileList(vless, wsList, opts = {}) {
  if (!vless) throw new Error("VLESS link is not set.");
  if (!Array.isArray(wsList) || wsList.length === 0) {
    throw new Error("At least one Windscribe config is required.");
  }
  const seenNames = new Set();
  return wsList.map((ws) =>
    buildVlessXrayConfig({
      vless,
      ws,
      opts: {
        ...opts,
        remarks: makeUniqueTag(`WS ${ws.name} · ${vless.remark}`, seenNames)
      }
    })
  );
}

export function buildVlessDesktop(vless, ws, opts = {}) {
  return buildVlessXrayConfig({ vless, ws, opts });
}

export function buildVlessThroneXrayConfig(vless, wsList, opts = {}) {
  if (!vless) throw new Error("VLESS link is not set.");
  if (!Array.isArray(wsList) || wsList.length === 0) {
    throw new Error("At least one Windscribe config is required.");
  }
  const seenNames = new Set();
  return wsList.map((ws) => ({
    remarks: makeUniqueTag(`WS ${ws.name} · ${vless.remark}`, seenNames),
    log: { loglevel: "warning" },
    outbounds: [
      buildWireguardProxyOutbound({
        ws,
        innerMtu: opts.innerMtu,
        dialerProxy: "outer"
      }),
      buildXrayVlessOutbound(vless, opts, "outer")
    ]
  }));
}

export function buildVlessThroneLinks(vless, wsList, opts = {}) {
  return buildVlessThroneXrayConfig(vless, wsList, opts).map((cfg) => {
    const payload = {
      name: cfg.remarks,
      type: "custom",
      subtype: "xrayfullconfig",
      config: JSON.stringify({
        log: cfg.log,
        outbounds: cfg.outbounds
      })
    };
    return `throne://add/${utf8ToBase64Url(JSON.stringify(payload))}`;
  });
}

export function parseCustomEndpoints(rawText) {
  const parts = String(rawText || "")
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const out = [];
  for (const item of parts) {
    if (item.startsWith("[")) {
      const { host, port } = splitHostPort(item);
      out.push({ server: host, port });
    } else if (isIpv6(item)) {
      out.push({ server: item.replace(/^\[|\]$/g, ""), port: null });
    } else if (/:\d+$/.test(item)) {
      const { host, port } = splitHostPort(item);
      out.push({ server: host, port });
    } else {
      out.push({ server: item, port: null });
    }
  }
  return out;
}

export function generateMasqueEndpoints({
  preset = "rnd4",
  count = 1,
  portMode = "443",
  customText = "",
  rng = Math.random
} = {}) {
  const total = Math.max(1, Number(count) || 1);
  const randInt = (a, b) => a + Math.floor(rng() * (b - a + 1));
  const randHex = () => randInt(0, 65535).toString(16);

  const pickPort = (() => {
    if (String(portMode) === "random") {
      const pool = MASQUE_PORTS.slice();
      for (let i = pool.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        [pool[i], pool[j]] = [pool[j], pool[i]];
      }
      let idx = 0;
      return () => pool[idx++ % pool.length];
    }
    const fixed = Number(portMode) || 443;
    return () => fixed;
  })();

  const used = new Set();
  const nextRndV4 = (subnet = 198) => {
    for (let g = 0; g < 500; g++) {
      const ip = `162.159.${subnet}.${randInt(1, 254)}`;
      if (!used.has(ip) || used.size >= 254) {
        used.add(ip);
        return ip;
      }
    }
    return `162.159.${subnet}.${randInt(1, 254)}`;
  };
  const nextRndV4All = () => nextRndV4(randInt(0, 1) === 0 ? 198 : 199);
  const nextRndV6 = () => {
    for (let g = 0; g < 500; g++) {
      const block = randInt(0, 1) === 0 ? "103" : "104";
      const ip = `2606:4700:${block}:0:${randHex()}:${randHex()}:${randHex()}:${randHex()}`;
      if (!used.has(ip)) {
        used.add(ip);
        return ip;
      }
    }
    return `2606:4700:${randInt(0, 1) === 0 ? "103" : "104"}:0:${randHex()}:${randHex()}:${randHex()}:${randHex()}`;
  };

  let rawEntries = [];
  if (preset === "rnd4") {
    for (let i = 0; i < total; i++) rawEntries.push({ server: nextRndV4(198), port: null });
  } else if (preset === "rnd4_all") {
    for (let i = 0; i < total; i++) rawEntries.push({ server: nextRndV4All(), port: null });
  } else if (preset === "rnd6") {
    for (let i = 0; i < total; i++) rawEntries.push({ server: nextRndV6(), port: null });
  } else if (preset === "rnd") {
    for (let i = 0; i < total; i++) {
      rawEntries.push({ server: i % 2 === 0 ? nextRndV4All() : nextRndV6(), port: null });
    }
  } else if (preset === "official4") {
    const list = ["162.159.198.2", "162.159.199.2"];
    for (let i = 0; i < total; i++) rawEntries.push({ server: list[i % list.length], port: null });
  } else if (preset === "official6") {
    const list = ["2606:4700:103::2", "2606:4700:104::2"];
    for (let i = 0; i < total; i++) rawEntries.push({ server: list[i % list.length], port: null });
  } else if (preset === "backup") {
    const list = ["162.159.198.2", ...BACKUP_MASQUE_ENDPOINTS.slice(0, 2), "2606:4700:103::2", ...BACKUP_MASQUE_ENDPOINTS.slice(2)];
    for (let i = 0; i < total; i++) rawEntries.push({ server: list[i % list.length], port: null });
  } else if (preset === "custom") {
    const parsed = parseCustomEndpoints(customText);
    const list = parsed.length ? parsed : [{ server: "162.159.198.2", port: null }];
    for (let i = 0; i < total; i++) rawEntries.push({ ...list[i % list.length] });
  } else {
    for (let i = 0; i < total; i++) rawEntries.push({ server: nextRndV4(), port: null });
  }

  return rawEntries.map((item) => ({
    server: item.server,
    port: item.port || pickPort()
  }));
}

function expandChainedProfiles(wsList, opts = {}) {
  if (!Array.isArray(wsList) || wsList.length === 0) {
    throw new Error("At least one Windscribe config is required.");
  }

  const variants = Math.max(1, Math.min(10, Number(opts.variantsPerLocation) || 1));
  const endpoints =
    Array.isArray(opts.endpointList) && opts.endpointList.length > 0 ? opts.endpointList : null;
  const fallbackEp = {
    server: String(opts.masqueEndpoint || "162.159.198.2").trim(),
    port: Number(opts.masquePort || 443)
  };
  const primarySni = String(opts.sni || DEFAULT_SNI).trim() || DEFAULT_SNI;
  const sniRest = MASQUE_SNI_PRESETS.filter(
    (s) => s !== primarySni && !/cloudflareclient\.com$/.test(s)
  );

  const profiles = [];
  let index = 0;
  for (const ws of wsList) {
    for (let v = 0; v < variants; v++) {
      const ep = endpoints ? endpoints[index % endpoints.length] : fallbackEp;
      const sni =
        opts.rotateSni && index > 0 && sniRest.length > 0
          ? sniRest[(index - 1) % sniRest.length]
          : primarySni;
      profiles.push({ ws, ep, sni, index, variants, hasExplicitEndpoints: !!endpoints });
      index++;
    }
  }
  return profiles;
}

function makeUniqueTag(base, seen) {
  let tag = base;
  let n = 2;
  while (seen.has(tag)) {
    tag = `${base} #${n++}`;
  }
  seen.add(tag);
  return tag;
}

function buildSingboxWgEndpoint({ tag, ws, detour, innerMtu, keepalive = 25 }) {
  const rawAddrs = ws.address && ws.address.length > 0 ? ws.address : ["10.0.0.2/32"];
  const address = rawAddrs.map((a) => (a.includes(":") ? ensureCidr(a, 128) : ensureCidr(a, 32)));
  const innerHost = (ws.resolvedIp || ws.host || "").trim().replace(/^\[|\]$/g, "");

  const peer = {
    address: innerHost,
    port: Number(ws.port),
    public_key: ws.publicKey,
    allowed_ips: ws.allowedIPs && ws.allowedIPs.length > 0 ? ws.allowedIPs : ["0.0.0.0/0", "::/0"]
  };
  if (Number(keepalive) > 0) peer.persistent_keepalive_interval = Number(keepalive);
  if (ws.presharedKey) peer.pre_shared_key = ws.presharedKey;

  return {
    type: "wireguard",
    tag,
    system: false,
    mtu: Number(innerMtu || 1200),
    address,
    private_key: ws.privateKey,
    peers: [peer],
    detour
  };
}

export function buildMobileList(warp, wsList, opts = {}) {
  const profiles = expandChainedProfiles(wsList, opts);
  return profiles.map(({ ws, ep, sni, variants, hasExplicitEndpoints }) => {
    const itemOpts = {
      ...opts,
      masqueEndpoint: ep.server,
      masquePort: ep.port,
      sni
    };
    if (hasExplicitEndpoints && (variants > 1 || opts.labelEndpoints)) {
      itemOpts.remarks = `WS ${ws.name} · ${formatHostPort(ep.server, ep.port)}`;
    }
    return buildXrayConfig({ warp, ws, opts: itemOpts });
  });
}

export function utf8ToBase64Url(str) {
  const bytes = new TextEncoder().encode(String(str));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_");
}

export function buildThroneFullConfig({ warp, ws, ep, sni, opts = {} }) {
  if (!warp) throw new Error("WARP key is not set.");
  if (!ws) throw new Error("Windscribe config is not set.");

  const mode = opts.mode === "h3" ? "h3" : "h2";
  const includeV6 = opts.includeV6 !== false;
  const iranDirect = opts.iranDirect !== false;
  const innerMtu = Number(opts.innerMtu || 1200);
  const fingerprint = resolveFingerprint(opts.fingerprint);

  const warpAddress = [ensureCidr(warp.v4, 32)];
  if (includeV6 && warp.v6) {
    warpAddress.push(ensureCidr(warp.v6, 128));
  }

  const dnsCandidates =
    opts.useWsDns && ws.dns?.length
      ? ws.dns
      : String(opts.dns || "1.1.1.1")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
  const firstPlainDns = dnsCandidates.find((d) => isIpAddress(d)) || "1.1.1.1";

  const dnsConfig = {
    servers: [
      { tag: "dns-remote", type: "udp", server: firstPlainDns, detour: "proxy" },
      { tag: "dns-local", type: "local" }
    ],
    final: "dns-remote"
  };
  if (iranDirect) {
    dnsConfig.rules = [
      { action: "route", domain_suffix: [".ir"], server: "dns-local" },
      { action: "route", rule_set: ["geosite-ir"], server: "dns-local" }
    ];
  }

  const routeExcludeAddress = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "255.255.255.255/32",
    "::1/128"
  ];
  const masqueCidr = isIpAddress(ep.server)
    ? ensureCidr(ep.server.replace(/^\[|\]$/g, ""), ep.server.includes(":") ? 128 : 32)
    : "";
  if (masqueCidr) {
    routeExcludeAddress.push(masqueCidr);
  }

  const rules = [{ action: "sniff" }, { action: "hijack-dns", protocol: "dns" }];
  if (opts.blockQuic !== false) {
    rules.push({ action: "reject", protocol: "quic" });
  }
  if (masqueCidr) {
    rules.push({ action: "route", ip_cidr: [masqueCidr], outbound: "direct" });
  }
  rules.push({ action: "route", ip_is_private: true, outbound: "direct" });
  if (iranDirect) {
    rules.push({ action: "route", domain_suffix: [".ir"], outbound: "direct" });
    rules.push({
      action: "route",
      rule_set: ["geosite-ir", "geoip-ir"],
      outbound: "direct"
    });
  }

  const routeConfig = {
    auto_detect_interface: true,
    rules,
    final: "proxy",
    default_domain_resolver: "dns-local"
  };
  if (iranDirect) {
    routeConfig.rule_set = [
      {
        type: "remote",
        tag: "geosite-ir",
        format: "binary",
        url: "https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-sing-box-rules@rule-set/geosite-ir.srs"
      },
      {
        type: "remote",
        tag: "geoip-ir",
        format: "binary",
        url: "https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-sing-box-rules@rule-set/geoip-ir.srs"
      }
    ];
  }

  const masqueTls = { enabled: true, server_name: sni };
  if (mode === "h2" && fingerprint) {
    masqueTls.utls = { enabled: true, fingerprint };
  }
  const masqueEndpoint = {
    type: "masque",
    tag: "warp",
    server: ep.server,
    server_port: Number(ep.port),
    private_key: warp.priv,
    peer_public_key: warp.pub,
    http_version: mode === "h3" ? 3 : 2,
    mtu: 1280,
    address: warpAddress,
    tls: masqueTls
  };
  if (mode === "h2" && opts.finalmask) {
    masqueEndpoint.tls_fragment = {
      enabled: true,
      size: "10-30",
      sleep: "2-5"
    };
  }

  const config = {
    log: { level: "info" },
    dns: dnsConfig,
    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        address: ["172.19.0.1/30"],
        mtu: innerMtu,
        auto_route: true,
        strict_route: true,
        route_exclude_address: routeExcludeAddress,
        dns_mode: "hijack"
      },
      { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 }
    ],
    outbounds: [{ type: "direct", tag: "direct" }],
    endpoints: [
      masqueEndpoint,
      buildSingboxWgEndpoint({
        tag: "proxy",
        ws,
        detour: "warp",
        innerMtu
      })
    ],
    route: routeConfig
  };
  if (iranDirect) {
    config.experimental = {
      cache_file: {
        enabled: true
      }
    };
  }
  return config;
}

export function buildThroneLinks(warp, wsList, opts = {}) {
  if (!warp) throw new Error("WARP key is not set.");
  const profiles = expandChainedProfiles(wsList, opts);
  const seenNames = new Set();

  return profiles.map(({ ws, ep, sni }) => {
    const name = makeUniqueTag(
      `WS ${ws.name} · ${formatHostPort(ep.server, ep.port)}`,
      seenNames
    );
    const fullConfig = buildThroneFullConfig({ warp, ws, ep, sni, opts });
    const payload = {
      name,
      type: "custom",
      subtype: "fullconfig",
      config: JSON.stringify(fullConfig)
    };
    return `throne://add/${utf8ToBase64Url(JSON.stringify(payload))}`;
  });
}

export function buildThroneConfig(warp, wsList, opts = {}) {
  return buildThroneLinks(warp, wsList, opts).join("\n");
}

/** Clean outbounds-only Xray JSON array for Throne Desktop (imports natively as Custom Xray Config). */
export function buildThroneXrayConfig(warp, wsList, opts = {}) {
  if (!warp) throw new Error("WARP key is not set.");
  const profiles = expandChainedProfiles(wsList, opts);
  const seenNames = new Set();

  return profiles.map(({ ws, ep, sni }) => ({
    remarks: makeUniqueTag(`WS ${ws.name} · ${formatHostPort(ep.server, ep.port)}`, seenNames),
    log: { loglevel: "warning" },
    outbounds: [
      buildWireguardProxyOutbound({
        ws,
        innerMtu: opts.innerMtu,
        dialerProxy: "warp"
      }),
      buildMasqueOutbound(
        warp,
        {
          ...opts,
          masqueEndpoint: ep.server,
          masquePort: ep.port,
          sni
        },
        "warp"
      )
    ]
  }));
}

export function buildHiddifyConfig(warp, wsList, opts = {}) {
  if (!warp) throw new Error("WARP key is not set.");
  const profiles = expandChainedProfiles(wsList, opts);
  const mode = opts.mode === "h3" ? "h3" : "h2";
  const includeV6 = opts.includeV6 !== false;

  const seenTags = new Set(["direct"]);
  const masqueOutbounds = [];
  const wgEndpoints = [];

  for (const { ws, ep, sni, index } of profiles) {
    const warpTag = `warp-${index} §hide§`;
    const isV6 = ep.server.includes(":");
    const hp = formatHostPort(ep.server, ep.port);

    const device = {
      private_key: warp.priv,
      endpoint_public_key: warp.pub,
      ipv4: warp.v4,
      ipv6: includeV6 ? warp.v6 || "" : "",
      endpoint_v4: isV6 ? "" : hp,
      endpoint_v6: isV6 ? hp : "",
      endpoint_h2_v4: isV6 ? "" : hp,
      endpoint_h2_v6: isV6 ? hp : ""
    };
    if (warp.id) device.id = warp.id;

    const masqueOut = {
      type: "masque",
      tag: warpTag,
      vhttp: mode,
      server_name: sni,
      use_ipv6: isV6,
      device
    };
    if (opts.finalmask && mode === "h2") {
      masqueOut.tls = { fragment: true };
    }
    masqueOutbounds.push(masqueOut);

    const wgTag = makeUniqueTag(`WS ${ws.name} · ${hp}`, seenTags);
    wgEndpoints.push(
      buildSingboxWgEndpoint({
        tag: wgTag,
        ws,
        detour: warpTag,
        innerMtu: opts.innerMtu,
        keepalive: 0
      })
    );
  }

  return {
    log: { level: "info" },
    outbounds: [{ type: "direct", tag: "direct" }, ...masqueOutbounds],
    endpoints: wgEndpoints
  };
}

function formatHiddifyProfileTitle(wsList) {
  const cleanSingle = String(wsList[0]?.name || "Windscribe")
    .replace(/[\r\n]+/g, " ")
    .trim();
  return wsList.length === 1 ? `WinARP · ${cleanSingle || "Windscribe"}` : `WinARP · ${wsList.length} Locations`;
}

export function buildHiddifyText(warp, wsList, opts = {}) {
  const cfg = buildHiddifyConfig(warp, wsList, opts);
  return `//profile-title: ${formatHiddifyProfileTitle(wsList)}\n${JSON.stringify(cfg, null, 2)}`;
}

export function buildVlessHiddifyConfig(vless, wsList, opts = {}) {
  if (!vless) throw new Error("VLESS link is not set.");
  if (!Array.isArray(wsList) || wsList.length === 0) {
    throw new Error("At least one Windscribe config is required.");
  }

  const outerTag = "outer-0 §hide§";
  const vlessOutbound = buildSingboxVlessOutbound(vless, opts, outerTag);
  const seenTags = new Set(["direct", outerTag]);
  const wgEndpoints = wsList.map((ws) => {
    const wgTag = makeUniqueTag(`WS ${ws.name} · ${vless.remark}`, seenTags);
    return buildSingboxWgEndpoint({
      tag: wgTag,
      ws,
      detour: outerTag,
      innerMtu: opts.innerMtu,
      keepalive: 0
    });
  });

  return {
    log: { level: "info" },
    outbounds: [{ type: "direct", tag: "direct" }, vlessOutbound],
    endpoints: wgEndpoints
  };
}

export function buildVlessHiddifyText(vless, wsList, opts = {}) {
  const cfg = buildVlessHiddifyConfig(vless, wsList, opts);
  return `//profile-title: ${formatHiddifyProfileTitle(wsList)}\n${JSON.stringify(cfg, null, 2)}`;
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
