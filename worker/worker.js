// Single-file Cloudflare Worker for WinARP (WARP MASQUE account registration)
// Paste this entire file into the Cloudflare Workers dashboard editor or deploy via wrangler.
// Mirrors src/warp-register.js without external imports so it works standalone.

const API_BASE = "https://api.cloudflareclient.com/v0a4471";

const CF_HEADERS = {
  "User-Agent": "WARP for Android",
  "CF-Client-Version": "a-6.35-4471",
  "Content-Type": "application/json; charset=UTF-8"
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Cache-Control": "no-store"
};

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function randomBytes(len) {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

function randomHex(lenBytes) {
  return Array.from(randomBytes(lenBytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

function readDerLength(bytes, offset) {
  const first = bytes[offset];
  if (first < 0x80) return { length: first, next: offset + 1 };
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 4 || offset + 1 + numBytes > bytes.length) {
    throw new Error("Invalid ASN.1 DER length");
  }
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = (length << 8) | bytes[offset + 1 + i];
  }
  return { length, next: offset + 1 + numBytes };
}

function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) throw new Error("Unexpected end of DER");
  const tag = bytes[offset];
  const { length, next } = readDerLength(bytes, offset + 1);
  const end = next + length;
  if (end > bytes.length) throw new Error("DER element exceeds buffer");
  return { tag, valueOffset: next, valueLength: length, end, value: bytes.subarray(next, end) };
}

function encodeDerLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  if (len <= 0xff) return new Uint8Array([0x81, len]);
  return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
}

const P256_NAMED_CURVE_TAG0 = new Uint8Array([
  0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
]);

function extractSec1FromPkcs8(pkcs8Input) {
  const bytes = new Uint8Array(pkcs8Input);
  const top = readDerTlv(bytes, 0);
  if (top.tag !== 0x30) throw new Error("PKCS8 is not an ASN.1 SEQUENCE");

  let cursor = top.valueOffset;
  const version = readDerTlv(bytes, cursor);
  cursor = version.end;
  const algId = readDerTlv(bytes, cursor);
  cursor = algId.end;
  const privOctet = readDerTlv(bytes, cursor);
  if (privOctet.tag !== 0x04) throw new Error("PKCS8 missing privateKey OCTET STRING");

  const sec1 = privOctet.value;
  const innerSeq = readDerTlv(sec1, 0);
  let innerCursor = innerSeq.valueOffset;
  innerCursor = readDerTlv(sec1, innerCursor).end;
  innerCursor = readDerTlv(sec1, innerCursor).end;

  if (innerCursor < innerSeq.end && sec1[innerCursor] === 0xa0) {
    return sec1;
  }

  const head = sec1.subarray(innerSeq.valueOffset, innerCursor);
  const tail = sec1.subarray(innerCursor, innerSeq.end);
  const bodyLen = head.length + P256_NAMED_CURVE_TAG0.length + tail.length;
  const lenBytes = encodeDerLength(bodyLen);
  const out = new Uint8Array(1 + lenBytes.length + bodyLen);
  let pos = 0;
  out[pos++] = 0x30;
  out.set(lenBytes, pos);
  pos += lenBytes.length;
  out.set(head, pos);
  pos += head.length;
  out.set(P256_NAMED_CURVE_TAG0, pos);
  pos += P256_NAMED_CURVE_TAG0.length;
  out.set(tail, pos);
  return out;
}

async function cfRequest(path, method, body, token = "") {
  const headers = { ...CF_HEADERS };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });

  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (_) {}

  if (!res.ok) {
    const cfMsg =
      data?.errors?.[0]?.message ||
      data?.message ||
      text.trim().slice(0, 180) ||
      res.statusText;
    const isRateLimit = res.status === 429 || /1015/.test(text);
    const err = new Error(
      isRateLimit ? `Cloudflare rate limit (${res.status}): ${cfMsg}` : `Cloudflare API error (${res.status}): ${cfMsg}`
    );
    err.status = res.status;
    throw err;
  }

  return data;
}

async function registerWarpMasque() {
  const regPayload = {
    key: bytesToBase64(randomBytes(32)),
    install_id: "",
    fcm_token: "",
    tos: new Date().toISOString().replace("Z", "+00:00"),
    model: "PC",
    serial_number: randomHex(8),
    os_version: "",
    key_type: "curve25519",
    tunnel_type: "wireguard",
    locale: "en_US"
  };

  const accountData = await cfRequest("/reg", "POST", regPayload);
  if (!accountData?.id || !accountData?.token) {
    throw new Error("Cloudflare /reg response missing id or token");
  }

  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const pkcs8Buf = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
  const spkiBuf = await crypto.subtle.exportKey("spki", keyPair.publicKey);

  const sec1Bytes = extractSec1FromPkcs8(pkcs8Buf);
  const spkiBytes = new Uint8Array(spkiBuf);

  const updated = await cfRequest(
    `/reg/${accountData.id}`,
    "PATCH",
    {
      key: bytesToBase64(spkiBytes),
      key_type: "secp256r1",
      tunnel_type: "masque"
    },
    accountData.token
  );

  const peer = updated?.config?.peers?.[0];
  const addrs = updated?.config?.interface?.addresses;
  if (!peer?.public_key || !addrs?.v4) {
    throw new Error("Cloudflare MASQUE enrollment response missing peer key or tunnel IPv4");
  }

  return {
    private_key: bytesToBase64(sec1Bytes),
    endpoint_v4: String(peer.endpoint?.v4 || "").replace(/:\d+$/, "") || "162.159.198.1",
    endpoint_v6: String(peer.endpoint?.v6 || "").replace(/^\[/, "").replace(/\]:\d+$/, "") || "2606:4700:d0::a29f:c601",
    endpoint_h2_v4: "162.159.198.2",
    endpoint_h2_v6: "2606:4700:103::2",
    endpoint_pub_key: peer.public_key,
    license: updated?.account?.license || accountData?.account?.license || "",
    id: updated.id || accountData.id,
    access_token: accountData.token,
    ipv4: addrs.v4,
    ipv6: addrs.v6 || ""
  };
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS
    }
  });
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method !== "GET") {
      return jsonResponse({ success: false, message: "Method not allowed. Use GET." }, 405);
    }

    try {
      const cfg = await registerWarpMasque();
      return jsonResponse(cfg, 200);
    } catch (err) {
      const status = err.status === 429 ? 429 : 502;
      return jsonResponse({ success: false, message: err.message || String(err) }, status);
    }
  }
};
