import test from "node:test";
import assert from "node:assert/strict";
import {
  BACKUP_MASQUE_ENDPOINTS,
  DEFAULT_WARP_ENDPOINT_PUBKEY,
  MASQUE_PORTS,
  buildDesktop,
  buildHiddifyConfig,
  buildHiddifyText,
  buildMasqueOnlyConfig,
  buildMobileList,
  buildThroneConfig,
  buildThroneLinks,
  buildThroneXrayConfig,
  buildVlessDesktop,
  buildVlessHiddifyConfig,
  buildVlessHiddifyText,
  buildVlessMobileList,
  buildVlessThroneLinks,
  buildVlessThroneXrayConfig,
  buildXrayConfig,
  generateMasqueEndpoints,
  parseCustomEndpoints,
  parseVlessLink,
  parseWarpKey,
  parseWarpPoolEntry,
  parseWindscribeConf
} from "../src/core.js";
import { extractSec1FromPkcs8 } from "../src/warp-register.js";
import { STRINGS, t } from "../src/i18n.js";

const SAMPLE_WARP = {
  private_key: "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIAtX4i3k\n-----END EC PRIVATE KEY-----",
  endpoint_pub_key: "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest\n-----END PUBLIC KEY-----\n",
  ipv4: "172.16.0.2",
  ipv6: "2606:4700:110:8a36::2",
  endpoint_v4: "162.159.198.1",
  endpoint_v6: "2606:4700:d0::a29f:c601",
  id: "abc-123"
};

test("parseWarpKey accepts usque, worker, and Masque-Generator {content} shapes", () => {
  const usque = parseWarpKey(JSON.stringify(SAMPLE_WARP));
  assert.equal(usque.priv, "MHcCAQEEIAtX4i3k");
  assert.equal(usque.pub, "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest");
  assert.equal(usque.v4, "172.16.0.2");
  assert.equal(usque.v6, "2606:4700:110:8a36::2");
  assert.equal(usque.id, "abc-123");

  const wrapped = parseWarpKey(JSON.stringify({ success: true, content: SAMPLE_WARP }));
  assert.deepEqual(wrapped, usque);

  const workerPlain = parseWarpKey({ ...SAMPLE_WARP, private_key: "MHcCAQEEIAtX4i3k" });
  assert.equal(workerPlain.priv, "MHcCAQEEIAtX4i3k");
});

test("parseWarpKey rejects missing required fields or failure responses", () => {
  assert.throws(() => parseWarpKey(""), /empty/);
  assert.throws(() => parseWarpKey("{bad"), /Invalid WARP key JSON/);
  assert.throws(() => parseWarpKey({ success: false, message: "rate limited" }), /rate limited/);
  assert.throws(() => parseWarpKey({ error: "1015 rate limit" }), /1015 rate limit/);
  assert.throws(() => parseWarpKey({ private_key: "a", ipv4: "172.16.0.2" }), /endpoint_pub_key/);
});

test("parseWarpPoolEntry parses /api/list entries with fallback endpoint public key", () => {
  const entry = {
    id: "pool-id-1",
    private_key_raw: "MHcCAQEEIHkBcR8Mu+vN",
    address: "172.16.0.2/32,2606:4700:110:8acc::1/128",
    endpoint: "162.159.198.2:443"
  };
  const parsed = parseWarpPoolEntry(entry);
  assert.equal(parsed.priv, "MHcCAQEEIHkBcR8Mu+vN");
  assert.equal(parsed.pub, DEFAULT_WARP_ENDPOINT_PUBKEY);
  assert.equal(parsed.v4, "172.16.0.2");
  assert.equal(parsed.v6, "2606:4700:110:8acc::1");
  assert.equal(parsed.endpointV4, "162.159.198.2");
  assert.equal(parsed.id, "pool-id-1");

  assert.throws(() => parseWarpPoolEntry({ address: "172.16.0.2/32" }), /private_key/);
  assert.throws(() => parseWarpPoolEntry({ private_key_raw: "abc", address: "2606::1/128" }), /IPv4/);
});

test("parseWindscribeConf handles CRLF, PresharedKey, multiple addresses, and filename", () => {
  const conf = [
    "[Interface]",
    "PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
    "Address = 10.20.30.40/32, fd00::1/128",
    "DNS = 10.255.255.3",
    "",
    "[Peer]",
    "PublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=",
    "PresharedKey = ccccccccccccccccccccccccccccccccccccccccccc=",
    "AllowedIPs = 0.0.0.0/0, ::/0",
    "Endpoint = de-fra-wg-001.whiskergalaxy.com:443"
  ].join("\r\n");

  const parsed = parseWindscribeConf(conf, "/downloads/Frankfurt-DE.conf");
  assert.equal(parsed.name, "Frankfurt-DE");
  assert.equal(parsed.privateKey, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=");
  assert.deepEqual(parsed.address, ["10.20.30.40/32", "fd00::1/128"]);
  assert.deepEqual(parsed.dns, ["10.255.255.3"]);
  assert.equal(parsed.publicKey, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=");
  assert.equal(parsed.presharedKey, "ccccccccccccccccccccccccccccccccccccccccccc=");
  assert.deepEqual(parsed.allowedIPs, ["0.0.0.0/0", "::/0"]);
  assert.equal(parsed.host, "de-fra-wg-001.whiskergalaxy.com");
  assert.equal(parsed.port, 443);
  assert.equal(parsed.resolvedIp, "");
});

test("parseWindscribeConf handles missing PresharedKey and IPv6 endpoints", () => {
  const conf = `
# Windscribe comment
[Interface]
PrivateKey = privkey==
Address = 10.1.2.3/32

[Peer]
PublicKey = pubkey==
Endpoint = [2001:db8::1]:51820
`;
  const parsed = parseWindscribeConf(conf);
  assert.equal(parsed.name, "2001:db8::1");
  assert.equal(parsed.presharedKey, "");
  assert.equal(parsed.host, "2001:db8::1");
  assert.equal(parsed.port, 51820);
  assert.equal(parsed.resolvedIp, "2001:db8::1");
  assert.equal(parsed.endpoint, "[2001:db8::1]:51820");
});

test("parseWindscribeConf throws clear errors on missing fields", () => {
  assert.throws(() => parseWindscribeConf("[Interface]\nAddress=10.0.0.1/32"), /PrivateKey/);
  assert.throws(() => parseWindscribeConf("[Interface]\nPrivateKey=x\n[Peer]\nEndpoint=1.2.3.4:443"), /PublicKey/);
  assert.throws(() => parseWindscribeConf("[Interface]\nPrivateKey=x\n[Peer]\nPublicKey=y"), /Endpoint/);
});

test("buildXrayConfig chains WireGuard proxy outbound via dialerProxy to MASQUE warp outbound", () => {
  const warp = parseWarpKey(SAMPLE_WARP);
  const ws = parseWindscribeConf(
    `[Interface]
PrivateKey = priv==
Address = 10.5.5.5/32
DNS = 10.255.255.3
[Peer]
PublicKey = pub==
PresharedKey = psk==
Endpoint = fra.example.com:443`,
    "Germany.conf"
  );
  ws.resolvedIp = "198.51.100.10";

  const cfg = buildXrayConfig({
    warp,
    ws,
    opts: { mode: "h2", innerMtu: 1180, finalmask: true, iranDirect: true, blockQuic: true }
  });

  assert.equal(cfg.remarks, "WS Germany via WARP");
  assert.equal(cfg.outbounds.length, 4);
  assert.deepEqual(cfg.outbounds.map((o) => o.tag), ["proxy", "warp", "direct", "block"]);

  const wg = cfg.outbounds[0];
  assert.equal(wg.protocol, "wireguard");
  assert.equal(wg.settings.mtu, 1180);
  assert.equal(wg.settings.noKernelTun, true);
  assert.equal(wg.settings.peers[0].endpoint, "198.51.100.10:443");
  assert.equal(wg.settings.peers[0].preSharedKey, "psk==");
  assert.equal(wg.settings.peers[0].keepAlive, 25);
  assert.equal(wg.streamSettings.sockopt.dialerProxy, "warp");

  const mq = cfg.outbounds[1];
  assert.equal(mq.protocol, "masque");
  assert.equal(mq.settings.address, "162.159.198.2");
  assert.equal(mq.settings.port, 443);
  assert.equal(mq.streamSettings.method, "masque");
  assert.deepEqual(mq.streamSettings.tlsSettings.alpn, ["h2"]);
  assert.equal(mq.streamSettings.tlsSettings.fingerprint, "chrome");
  assert.deepEqual(mq.streamSettings.masqueSettings.warp.address, [
    "172.16.0.2/32",
    "2606:4700:110:8a36::2/128"
  ]);
  assert.equal(mq.streamSettings.finalmask.tcp[0].type, "fragment");
  assert.deepEqual(mq.streamSettings.finalmask.tcp[0].settings.lengths, ["10-30"]);
  assert.deepEqual(mq.streamSettings.finalmask.tcp[0].settings.delays, ["2-10"]);

  assert.ok(cfg.routing.rules.some((r) => r.network === "udp" && r.port === "443" && r.outboundTag === "block"));
  assert.ok(cfg.routing.rules.some((r) => r.outboundTag === "direct" && r.ip?.includes("geoip:ir")));
  assert.equal(cfg.dns.servers[0].address, "localhost");
});

test("buildXrayConfig respects routing toggles and h3 noise finalmask", () => {
  const warp = parseWarpKey(SAMPLE_WARP);
  const ws = parseWindscribeConf(
    "[Interface]\nPrivateKey=p\n[Peer]\nPublicKey=k\nEndpoint=203.0.113.1:443",
    "Test.conf"
  );

  const cfg = buildDesktop(warp, ws, {
    mode: "h3",
    finalmask: true,
    iranDirect: false,
    blockQuic: false,
    includeV6: false,
    dns: "8.8.8.8, 1.1.1.1"
  });

  const mq = cfg.outbounds[1];
  assert.deepEqual(mq.streamSettings.tlsSettings.alpn, ["h3"]);
  assert.equal(mq.streamSettings.tlsSettings.fingerprint, undefined);
  assert.equal(mq.streamSettings.finalmask.udp[0].type, "noise");
  assert.equal(mq.streamSettings.finalmask.udp[0].settings.noise[0].type, "exp");
  assert.deepEqual(mq.streamSettings.masqueSettings.warp.address, ["172.16.0.2/32"]);
  assert.deepEqual(cfg.dns.servers, ["8.8.8.8", "1.1.1.1"]);
  assert.ok(!cfg.routing.rules.some((r) => r.port === "443"));
  assert.ok(!cfg.routing.rules.some((r) => r.ip?.includes("geoip:ir")));

  const noFpCfg = buildDesktop(warp, ws, { mode: "h2", fingerprint: "none" });
  assert.equal(noFpCfg.outbounds[1].streamSettings.tlsSettings.fingerprint, undefined);
  const randFpCfg = buildDesktop(warp, ws, { mode: "h2", fingerprint: "randomized" });
  assert.equal(randFpCfg.outbounds[1].streamSettings.tlsSettings.fingerprint, "randomized");

  const list = buildMobileList(warp, [ws, ws], {});
  assert.equal(list.length, 2);
  assert.deepEqual(list[0].outbounds[1].streamSettings.tlsSettings.alpn, ["h2"]);

  const mqOnly = buildMasqueOnlyConfig(warp, { mode: "h3" });
  assert.equal(mqOnly.outbounds[0].tag, "proxy");
  assert.equal(mqOnly.outbounds[0].protocol, "masque");
  assert.deepEqual(mqOnly.outbounds[0].streamSettings.tlsSettings.alpn, ["h3"]);

  const mqOnlyDefault = buildMasqueOnlyConfig(warp, {});
  assert.deepEqual(mqOnlyDefault.outbounds[0].streamSettings.tlsSettings.alpn, ["h2"]);
  assert.equal(mqOnlyDefault.remarks, "WARP MASQUE (h2)");
});

test("extractSec1FromPkcs8 extracts SEC1 ECPrivateKey with prime256v1 OID", async () => {
  const kp = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const sec1 = extractSec1FromPkcs8(pkcs8);
  assert.equal(sec1[0], 0x30);
  // Contains prime256v1 OID (1.2.840.10045.3.1.7)
  const hex = Buffer.from(sec1).toString("hex");
  assert.ok(hex.includes("a00a06082a8648ce3d030107"));
});

test("i18n dictionaries have matching keys and interpolation works", () => {
  const enKeys = Object.keys(STRINGS.en).sort();
  const faKeys = Object.keys(STRINGS.fa).sort();
  assert.deepEqual(enKeys, faKeys);
  assert.equal(t("en", "outReadyMobile", { count: 3 }), "Ready (3 profile(s)).");
  assert.equal(t("fa", "outReadyMobile", { count: 3 }), "خروجی آماده است (3 پروفایل).");
});

test("generateMasqueEndpoints generates diverse IPv4, IPv6, backup, custom, and random ports", () => {
  const v4 = generateMasqueEndpoints({ preset: "rnd4", count: 5, portMode: "random" });
  assert.equal(v4.length, 5);
  assert.equal(new Set(v4.map((x) => x.server)).size, 5);
  v4.forEach((x) => {
    assert.match(x.server, /^162\.159\.198\.(\d+)$/);
    assert.ok(MASQUE_PORTS.includes(x.port));
  });

  const v4All = generateMasqueEndpoints({ preset: "rnd4_all", count: 8, portMode: "443" });
  assert.equal(v4All.length, 8);
  v4All.forEach((x) => {
    assert.match(x.server, /^162\.159\.19[89]\.(\d+)$/);
    assert.equal(x.port, 443);
  });

  const v6 = generateMasqueEndpoints({ preset: "rnd6", count: 3, portMode: "8443" });
  assert.equal(v6.length, 3);
  v6.forEach((x) => {
    assert.match(x.server, /^2606:4700:10[34]:0:/);
    assert.equal(x.port, 8443);
  });

  const mix = generateMasqueEndpoints({ preset: "rnd", count: 4, portMode: "443" });
  assert.match(mix[0].server, /^162\.159\.19[89]\./);
  assert.match(mix[1].server, /^2606:4700:10[34]:0:/);

  const bk = generateMasqueEndpoints({ preset: "backup", count: 4, portMode: "443" });
  assert.ok(bk.some((x) => BACKUP_MASQUE_ENDPOINTS.includes(x.server)));

  const parsedCustom = parseCustomEndpoints("162.159.198.50:8443\n[2606:4700:103::2]:4443, 162.159.198.99");
  assert.deepEqual(parsedCustom, [
    { server: "162.159.198.50", port: 8443 },
    { server: "2606:4700:103::2", port: 4443 },
    { server: "162.159.198.99", port: null }
  ]);

  const customEps = generateMasqueEndpoints({
    preset: "custom",
    count: 3,
    portMode: "8095",
    customText: "162.159.198.50:8443, 162.159.198.99"
  });
  assert.deepEqual(customEps, [
    { server: "162.159.198.50", port: 8443 },
    { server: "162.159.198.99", port: 8095 },
    { server: "162.159.198.50", port: 8443 }
  ]);
});

test("buildMobileList expands variantsPerLocation with distinct endpoints, ports, SNIs, and remarks", () => {
  const warp = parseWarpKey(SAMPLE_WARP);
  const ws = parseWindscribeConf(
    "[Interface]\nPrivateKey=p\n[Peer]\nPublicKey=k\nEndpoint=203.0.113.1:443",
    "DE.conf"
  );
  const endpointList = [
    { server: "162.159.198.11", port: 443 },
    { server: "162.159.198.22", port: 8443 },
    { server: "162.159.198.33", port: 8095 }
  ];
  const list = buildMobileList(warp, [ws], {
    variantsPerLocation: 3,
    endpointList,
    rotateSni: true,
    sni: "tgju.org"
  });
  assert.equal(list.length, 3);
  assert.equal(list[0].outbounds[1].settings.address, "162.159.198.11");
  assert.equal(list[0].outbounds[1].settings.port, 443);
  assert.equal(list[0].outbounds[1].streamSettings.tlsSettings.serverName, "tgju.org");
  assert.equal(list[0].remarks, "WS DE · 162.159.198.11:443");

  assert.equal(list[1].outbounds[1].settings.address, "162.159.198.22");
  assert.equal(list[1].outbounds[1].settings.port, 8443);
  assert.notEqual(list[1].outbounds[1].streamSettings.tlsSettings.serverName, "tgju.org");
  assert.equal(list[2].outbounds[1].settings.address, "162.159.198.33");
  assert.equal(list[2].outbounds[1].settings.port, 8095);
});

test("buildThroneLinks emits throne://add/<base64url> fullconfig links for Android and Desktop", () => {
  const warp = parseWarpKey(SAMPLE_WARP);
  const ws = parseWindscribeConf(
    "[Interface]\nPrivateKey=priv==\nAddress=10.5.5.5/32\n[Peer]\nPublicKey=pub==\nPresharedKey=psk==\nEndpoint=198.51.100.10:443",
    "DE.conf"
  );

  const decodeLink = (link) => {
    assert.ok(link.startsWith("throne://add/"));
    const b64 = link.slice("throne://add/".length);
    assert.match(b64, /^[A-Za-z0-9\-_=]+$/);
    assert.equal(b64.length % 4, 0);
    const std = b64.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(Buffer.from(std, "base64").toString("utf8"));
  };

  const singleLinks = buildThroneLinks(warp, [ws], {
    mode: "h2",
    masqueEndpoint: "162.159.198.42",
    masquePort: 8443,
    sni: "tgju.org",
    innerMtu: 1180,
    blockQuic: true,
    finalmask: true
  });
  assert.equal(singleLinks.length, 1);
  const payload0 = decodeLink(singleLinks[0]);
  assert.equal(payload0.name, "WS DE · 162.159.198.42:8443");
  assert.equal(payload0.type, "custom");
  assert.equal(payload0.subtype, "fullconfig");

  const cfg0 = JSON.parse(payload0.config);
  assert.equal(cfg0.inbounds[0].type, "tun");
  assert.equal(cfg0.inbounds[0].interface_name, undefined);
  assert.ok(cfg0.inbounds[0].route_exclude_address.includes("162.159.198.42/32"));
  assert.ok(cfg0.inbounds[0].route_exclude_address.includes("::1/128"));
  assert.ok(!cfg0.inbounds[0].route_exclude_address.includes("172.16.0.0/12"));
  assert.equal(cfg0.route.auto_detect_interface, true);
  assert.ok(cfg0.route.rules.some((r) => r.outbound === "direct" && r.ip_cidr?.includes("162.159.198.42/32")));
  assert.equal(cfg0.services, undefined);
  assert.ok(cfg0.dns.rules.some((r) => r.server === "dns-local" && r.domain_suffix?.includes(".ir")));
  assert.ok(cfg0.dns.rules.some((r) => r.server === "dns-local" && r.rule_set?.includes("geosite-ir")));
  assert.ok(cfg0.route.rules.some((r) => r.outbound === "direct" && r.domain_suffix?.includes(".ir")));
  assert.ok(
    cfg0.route.rules.some(
      (r) =>
        r.outbound === "direct" &&
        r.rule_set?.includes("geosite-ir") &&
        r.rule_set?.includes("geoip-ir")
    )
  );
  assert.equal(cfg0.route.rule_set.length, 2);
  assert.deepEqual(
    cfg0.route.rule_set.map((rs) => ({
      tag: rs.tag,
      type: rs.type,
      format: rs.format,
      hasJsdelivr: rs.url.startsWith("https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-sing-box-rules@rule-set/"),
      hasDownloadDetour: rs.download_detour !== undefined
    })),
    [
      { tag: "geosite-ir", type: "remote", format: "binary", hasJsdelivr: true, hasDownloadDetour: false },
      { tag: "geoip-ir", type: "remote", format: "binary", hasJsdelivr: true, hasDownloadDetour: false }
    ]
  );
  assert.deepEqual(cfg0.experimental, { cache_file: { enabled: true } });
  assert.ok(Array.isArray(cfg0.outbounds));
  assert.equal(cfg0.endpoints.length, 2);
  assert.equal(cfg0.endpoints[0].type, "masque");
  assert.equal(cfg0.endpoints[0].tag, "warp");
  assert.equal(cfg0.endpoints[0].http_version, 2);
  assert.equal(cfg0.endpoints[0].server, "162.159.198.42");
  assert.equal(cfg0.endpoints[0].server_port, 8443);
  assert.equal(cfg0.endpoints[0].tls.server_name, "tgju.org");
  assert.deepEqual(cfg0.endpoints[0].tls.utls, { enabled: true, fingerprint: "chrome" });
  assert.deepEqual(cfg0.endpoints[0].tls_fragment, { enabled: true, size: "10-30", sleep: "2-5" });
  assert.equal(cfg0.endpoints[1].type, "wireguard");
  assert.equal(cfg0.endpoints[1].tag, "proxy");
  assert.equal(cfg0.endpoints[1].detour, "warp");
  assert.equal(cfg0.endpoints[1].mtu, 1180);
  assert.equal(cfg0.endpoints[1].peers[0].pre_shared_key, "psk==");
  assert.ok(cfg0.route.rules.some((r) => r.action === "reject" && r.protocol === "quic"));

  const multiText = buildThroneConfig(warp, [ws], {
    mode: "h3",
    variantsPerLocation: 2,
    endpointList: [
      { server: "162.159.198.11", port: 443 },
      { server: "162.159.198.22", port: 8095 }
    ],
    rotateSni: true,
    sni: "tgju.org",
    blockQuic: false,
    iranDirect: false
  });
  const lines = multiText.split("\n");
  assert.equal(lines.length, 2);
  const cfgA = JSON.parse(decodeLink(lines[0]).config);
  const cfgB = JSON.parse(decodeLink(lines[1]).config);
  assert.equal(cfgA.services, undefined);
  assert.equal(cfgA.dns.rules, undefined);
  assert.equal(cfgA.route.rule_set, undefined);
  assert.equal(cfgA.experimental, undefined);
  assert.ok(!cfgA.route.rules.some((r) => r.domain_suffix?.includes(".ir") || r.rule_set));
  assert.equal(cfgA.endpoints[0].http_version, 3);
  assert.equal(cfgA.endpoints[0].tls.utls, undefined);
  assert.equal(cfgA.endpoints[0].tls_fragment, undefined);
  assert.notEqual(cfgA.endpoints[0].tls.server_name, cfgB.endpoints[0].tls.server_name);
  assert.ok(!cfgA.route.rules.some((r) => r.protocol === "quic"));

  const plainH2Links = buildThroneLinks(warp, [ws], {
    mode: "h2",
    fingerprint: "none",
    finalmask: false
  });
  const plainH2Cfg = JSON.parse(decodeLink(plainH2Links[0]).config);
  assert.equal(plainH2Cfg.endpoints[0].tls.utls, undefined);
  assert.equal(plainH2Cfg.endpoints[0].tls_fragment, undefined);
});

test("buildHiddifyConfig hides MASQUE outbounds with §hide§ and detours WireGuard endpoints through them", () => {
  const warp = parseWarpKey(SAMPLE_WARP);
  const ws = parseWindscribeConf(
    "[Interface]\nPrivateKey=priv==\nAddress=10.5.5.5/32\n[Peer]\nPublicKey=pub==\nEndpoint=198.51.100.10:443",
    "NL.conf"
  );

  const cfg = buildHiddifyConfig(warp, [ws], {
    mode: "h2",
    finalmask: true,
    variantsPerLocation: 2,
    endpointList: [
      { server: "162.159.198.42", port: 8443 },
      { server: "2606:4700:103::2", port: 443 }
    ],
    sni: "tgju.org"
  });

  assert.equal(cfg.outbounds.length, 3);
  assert.equal(cfg.outbounds[0].type, "direct");
  assert.equal(cfg.outbounds[1].type, "masque");
  assert.equal(cfg.outbounds[1].tag, "warp-0 §hide§");
  assert.equal(cfg.outbounds[1].vhttp, "h2");
  assert.equal(cfg.outbounds[1].use_ipv6, false);
  assert.equal(cfg.outbounds[1].device.endpoint_h2_v4, "162.159.198.42:8443");
  assert.equal(cfg.outbounds[1].device.id, "abc-123");
  assert.deepEqual(cfg.outbounds[1].tls, { fragment: true });

  assert.equal(cfg.outbounds[2].tag, "warp-1 §hide§");
  assert.equal(cfg.outbounds[2].use_ipv6, true);
  assert.equal(cfg.outbounds[2].device.endpoint_h2_v6, "[2606:4700:103::2]:443");

  assert.equal(cfg.endpoints.length, 2);
  assert.equal(cfg.endpoints[0].type, "wireguard");
  assert.equal(cfg.endpoints[0].detour, "warp-0 §hide§");
  assert.equal(cfg.endpoints[0].peers[0].persistent_keepalive_interval, undefined);
  assert.equal(cfg.endpoints[1].detour, "warp-1 §hide§");
  assert.equal(cfg.endpoints[1].peers[0].persistent_keepalive_interval, undefined);

  const text = buildHiddifyText(warp, [ws], {
    mode: "h2",
    masqueEndpoint: "162.159.198.42",
    masquePort: 8443,
    sni: "tgju.org"
  });
  const [firstLine, ...restLines] = text.split("\n");
  assert.equal(firstLine, "//profile-title: WinARP · NL");
  const parsed = JSON.parse(restLines.join("\n"));
  assert.equal(parsed.endpoints[0].peers[0].persistent_keepalive_interval, undefined);
});

test("buildThroneXrayConfig emits clean outbounds-only Xray array for Throne Desktop", () => {
  const warp = parseWarpKey(SAMPLE_WARP);
  const ws = parseWindscribeConf(
    "[Interface]\nPrivateKey=priv==\nAddress=10.5.5.5/32\n[Peer]\nPublicKey=pub==\nEndpoint=198.51.100.10:443",
    "FR.conf"
  );

  const list = buildThroneXrayConfig(warp, [ws], {
    variantsPerLocation: 2,
    endpointList: [
      { server: "162.159.198.11", port: 443 },
      { server: "162.159.198.22", port: 8443 }
    ],
    rotateSni: true,
    sni: "tgju.org",
    innerMtu: 1180
  });

  assert.equal(list.length, 2);
  assert.equal(list[0].remarks, "WS FR · 162.159.198.11:443");
  assert.equal(list[0].inbounds, undefined);
  assert.equal(list[0].dns, undefined);
  assert.equal(list[0].routing, undefined);
  assert.equal(list[0].outbounds.length, 2);
  assert.equal(list[0].outbounds[0].protocol, "wireguard");
  assert.equal(list[0].outbounds[0].tag, "proxy");
  assert.equal(list[0].outbounds[0].settings.mtu, 1180);
  assert.equal(list[0].outbounds[0].streamSettings.sockopt.dialerProxy, "warp");
  assert.equal(list[0].outbounds[1].protocol, "masque");
  assert.equal(list[0].outbounds[1].tag, "warp");
  assert.equal(list[0].outbounds[1].settings.address, "162.159.198.11");
  assert.equal(list[0].outbounds[1].settings.port, 443);
  assert.equal(list[0].outbounds[1].streamSettings.tlsSettings.serverName, "tgju.org");

  assert.equal(list[1].remarks, "WS FR · 162.159.198.22:8443");
  assert.equal(list[1].outbounds[1].settings.address, "162.159.198.22");
  assert.equal(list[1].outbounds[1].settings.port, 8443);
  assert.notEqual(list[1].outbounds[1].streamSettings.tlsSettings.serverName, "tgju.org");
});

test("parseVlessLink parses REALITY, WS+TLS, XHTTP+extra, gRPC, IPv6 and rejects invalid input", () => {
  const reality = parseVlessLink(
    "vless://11111111-1111-1111-1111-111111111111@203.0.113.5:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=pubKey123&sid=a1b2&spx=%2Ftest&type=tcp#MCI-Reality"
  );
  assert.equal(reality.uuid, "11111111-1111-1111-1111-111111111111");
  assert.equal(reality.host, "203.0.113.5");
  assert.equal(reality.port, 443);
  assert.equal(reality.type, "tcp");
  assert.equal(reality.security, "reality");
  assert.equal(reality.flow, "xtls-rprx-vision");
  assert.equal(reality.sni, "www.apple.com");
  assert.equal(reality.fp, "chrome");
  assert.equal(reality.pbk, "pubKey123");
  assert.equal(reality.sid, "a1b2");
  assert.equal(reality.spx, "/test");
  assert.equal(reality.remark, "MCI-Reality");

  const wsTls = parseVlessLink(
    "vless://22222222-2222-2222-2222-222222222222@[2001:db8::9]:8443?security=tls&type=websocket&host=cdn.example.com&path=%2Fws%3Fed%3D2048&sni=cdn.example.com&alpn=h2,http/1.1&allowInsecure=1#WS-Edge"
  );
  assert.equal(wsTls.host, "2001:db8::9");
  assert.equal(wsTls.port, 8443);
  assert.equal(wsTls.type, "ws");
  assert.equal(wsTls.security, "tls");
  assert.equal(wsTls.hostHeader, "cdn.example.com");
  assert.equal(wsTls.path, "/ws?ed=2048");
  assert.deepEqual(wsTls.alpn, ["h2", "http/1.1"]);
  assert.equal(wsTls.allowInsecure, true);

  const xhttp = parseVlessLink(
    `vless://33333333-3333-3333-3333-333333333333@x.example.com:443?type=splithttp&security=reality&pbk=pk&mode=packet-up&extra=${encodeURIComponent('{"scMaxEachPostBytes":1000000}')}#XHTTP`
  );
  assert.equal(xhttp.type, "xhttp");
  assert.equal(xhttp.mode, "packet-up");
  assert.deepEqual(xhttp.extra, { scMaxEachPostBytes: 1000000 });

  const grpc = parseVlessLink(
    "vless://44444444-4444-4444-4444-444444444444@g.example.com:443?type=grpc&security=tls&serviceName=gun&mode=multi"
  );
  assert.equal(grpc.type, "grpc");
  assert.equal(grpc.serviceName, "gun");
  assert.equal(grpc.mode, "multi");
  assert.equal(grpc.remark, "g.example.com");

  assert.throws(() => parseVlessLink("vmess://abc"), /No vless:\/\//);
  assert.throws(() => parseVlessLink("vless://@example.com:443"), /UUID/);
  assert.throws(() => parseVlessLink("vless://1111@example.com:443?security=reality"), /pbk/);
  assert.throws(() => parseVlessLink("vless://1111@example.com:443?type=xhttp&extra=notjson"), /extra/);
});

test("buildVlessXray, Throne, and Hiddify builders chain WireGuard over VLESS", () => {
  const ws = parseWindscribeConf(
    "[Interface]\nPrivateKey=priv==\nAddress=10.5.5.5/32\n[Peer]\nPublicKey=pub==\nEndpoint=198.51.100.10:443",
    "Zurich.conf"
  );
  const reality = parseVlessLink(
    "vless://11111111-1111-1111-1111-111111111111@203.0.113.5:443?flow=xtls-rprx-vision-udp443&security=reality&sni=www.apple.com&fp=chrome&pbk=pubKey123&sid=aa&type=tcp#RealityNode"
  );
  const wsTls = parseVlessLink(
    "vless://22222222-2222-2222-2222-222222222222@cdn.example.com:443?type=ws&security=tls&host=cdn.example.com&path=%2Fws#WsNode"
  );
  const xhttp = parseVlessLink(
    "vless://33333333-3333-3333-3333-333333333333@x.example.com:443?type=xhttp&security=reality&pbk=pk&path=%2Fx&mode=auto#XhttpNode"
  );

  const mobile = buildVlessMobileList(reality, [ws], { innerMtu: 1180 });
  assert.equal(mobile.length, 1);
  assert.equal(mobile[0].remarks, "WS Zurich · RealityNode");
  assert.equal(mobile[0].outbounds[0].protocol, "wireguard");
  assert.equal(mobile[0].outbounds[0].streamSettings.sockopt.dialerProxy, "outer");
  assert.equal(mobile[0].outbounds[1].protocol, "vless");
  assert.equal(mobile[0].outbounds[1].tag, "outer");
  assert.equal(mobile[0].outbounds[1].streamSettings.security, "reality");
  assert.equal(mobile[0].outbounds[1].streamSettings.realitySettings.publicKey, "pubKey123");

  const desktopWs = buildVlessDesktop(wsTls, ws, { finalmask: true, fingerprint: "randomized" });
  assert.equal(desktopWs.outbounds[1].streamSettings.wsSettings.path, "/ws");
  assert.equal(desktopWs.outbounds[1].streamSettings.tlsSettings.fingerprint, "randomized");
  assert.equal(desktopWs.outbounds[1].streamSettings.finalmask.tcp[0].settings.lengths[0], "10-30");

  const mobileXhttp = buildVlessMobileList(xhttp, [ws], {});
  assert.equal(mobileXhttp[0].outbounds[1].streamSettings.network, "xhttp");
  assert.equal(mobileXhttp[0].outbounds[1].streamSettings.xhttpSettings.path, "/x");

  const thronePc = buildVlessThroneXrayConfig(reality, [ws], { innerMtu: 1180 });
  assert.equal(thronePc.length, 1);
  assert.equal(thronePc[0].inbounds, undefined);
  assert.equal(thronePc[0].outbounds.length, 2);

  const throneLinks = buildVlessThroneLinks(xhttp, [ws], {});
  assert.equal(throneLinks.length, 1);
  const b64 = throneLinks[0].slice("throne://add/".length);
  const decoded = JSON.parse(Buffer.from(b64.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
  assert.equal(decoded.type, "custom");
  assert.equal(decoded.subtype, "xrayfullconfig");
  const innerCfg = JSON.parse(decoded.config);
  assert.equal(innerCfg.outbounds[0].streamSettings.sockopt.dialerProxy, "outer");
  assert.equal(innerCfg.outbounds[1].streamSettings.network, "xhttp");

  const hiddify = buildVlessHiddifyConfig(reality, [ws], {});
  assert.equal(hiddify.outbounds[1].type, "vless");
  assert.equal(hiddify.outbounds[1].tag, "outer-0 §hide§");
  assert.equal(hiddify.outbounds[1].flow, "xtls-rprx-vision");
  assert.equal(hiddify.outbounds[1].packet_encoding, "xudp");
  assert.equal(hiddify.outbounds[1].tls.reality.public_key, "pubKey123");
  assert.equal(hiddify.endpoints[0].detour, "outer-0 §hide§");
  assert.equal(hiddify.endpoints[0].peers[0].persistent_keepalive_interval, undefined);

  const hiddifyText = buildVlessHiddifyText(wsTls, [ws], { finalmask: true });
  assert.ok(hiddifyText.startsWith("//profile-title: WinARP · Zurich\n"));
  assert.throws(() => buildVlessHiddifyConfig(xhttp, [ws], {}), /does not support VLESS xhttp/);
});
