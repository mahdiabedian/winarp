const API_BASE = "https://api.cloudflareclient.com/v0a4471";

const CF_HEADERS = {
  "User-Agent": "WARP for Android",
  "CF-Client-Version": "a-6.35-4471",
  "Content-Type": "application/json; charset=UTF-8"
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
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function randomHex(lenBytes) {
  const buf = randomBytes(lenBytes);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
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
  return {
    tag,
    valueOffset: next,
    valueLength: length,
    end,
    value: bytes.subarray(next, end)
  };
}

function encodeDerLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  if (len <= 0xff) return new Uint8Array([0x81, len]);
  return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
}

// [0] EXPLICIT OBJECT IDENTIFIER 1.2.840.10045.3.1.7 (prime256v1 / secp256r1)
const P256_NAMED_CURVE_TAG0 = new Uint8Array([
  0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
]);

/**
 * Extracts the inner SEC1 ECPrivateKey DER bytes from a PKCS#8 PrivateKeyInfo DER buffer,
 * ensuring the [0] prime256v1 curve parameter is present for Go x509.ParseECPrivateKey / usque compatibility.
 */
export function extractSec1FromPkcs8(pkcs8Input) {
  const bytes = pkcs8Input instanceof Uint8Array ? pkcs8Input : new Uint8Array(pkcs8Input);
  const top = readDerTlv(bytes, 0);
  if (top.tag !== 0x30) throw new Error("PKCS8 is not an ASN.1 SEQUENCE");

  let cursor = top.valueOffset;
  const version = readDerTlv(bytes, cursor);
  if (version.tag !== 0x02) throw new Error("PKCS8 missing version INTEGER");
  cursor = version.end;

  const algId = readDerTlv(bytes, cursor);
  if (algId.tag !== 0x30) throw new Error("PKCS8 missing AlgorithmIdentifier SEQUENCE");
  cursor = algId.end;

  const privOctet = readDerTlv(bytes, cursor);
  if (privOctet.tag !== 0x04) throw new Error("PKCS8 missing privateKey OCTET STRING");

  const sec1 = privOctet.value;
  const innerSeq = readDerTlv(sec1, 0);
  if (innerSeq.tag !== 0x30) throw new Error("Inner SEC1 key is not an ASN.1 SEQUENCE");

  let innerCursor = innerSeq.valueOffset;
  const sec1Ver = readDerTlv(sec1, innerCursor);
  innerCursor = sec1Ver.end;
  const sec1Priv = readDerTlv(sec1, innerCursor);
  innerCursor = sec1Priv.end;

  // Already contains [0] parameters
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

async function cfRequest(fetchImpl, path, method, body, token = "") {
  const headers = { ...CF_HEADERS };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetchImpl(`${API_BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });

  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (_) {
    // non-JSON response (e.g., Cloudflare 1015 HTML/text)
  }

  if (!res.ok) {
    const cfMsg =
      data?.errors?.[0]?.message ||
      data?.message ||
      text.trim().slice(0, 180) ||
      res.statusText;
    const isRateLimit = res.status === 429 || /1015/.test(text);
    const prefix = isRateLimit
      ? `Cloudflare rate limit (${res.status})`
      : `Cloudflare API error (${res.status})`;
    const err = new Error(`${prefix}: ${cfMsg}`);
    err.status = res.status;
    err.rateLimited = isRateLimit;
    throw err;
  }

  if (!data || typeof data !== "object") {
    throw new Error(`Invalid JSON from Cloudflare API: ${text.slice(0, 120)}`);
  }

  return data;
}

/**
 * Registers a new free Cloudflare WARP account and enrolls an ECDSA P-256 MASQUE device key.
 * Returns an object matching usque config.json fields.
 */
export async function registerWarpMasque(fetchImpl = fetch, options = {}) {
  if (typeof fetchImpl !== "function") {
    throw new Error("A fetch implementation is required");
  }

  const fakeWgPub = bytesToBase64(randomBytes(32));
  const serial = randomHex(8);
  const tos = new Date().toISOString().replace("Z", "+00:00");

  const regPayload = {
    key: fakeWgPub,
    install_id: "",
    fcm_token: "",
    tos,
    model: options.model || "PC",
    serial_number: serial,
    os_version: "",
    key_type: "curve25519",
    tunnel_type: "wireguard",
    locale: options.locale || "en_US"
  };

  const accountData = await cfRequest(fetchImpl, "/reg", "POST", regPayload);
  if (!accountData?.id || !accountData?.token) {
    throw new Error("Cloudflare /reg response missing id or token");
  }

  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );

  const pkcs8Buf = await globalThis.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
  const spkiBuf = await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey);

  const sec1Bytes = extractSec1FromPkcs8(new Uint8Array(pkcs8Buf));
  const spkiBytes = new Uint8Array(spkiBuf);

  const enrollPayload = {
    key: bytesToBase64(spkiBytes),
    key_type: "secp256r1",
    tunnel_type: "masque"
  };
  if (options.deviceName) enrollPayload.name = options.deviceName;

  const updated = await cfRequest(
    fetchImpl,
    `/reg/${accountData.id}`,
    "PATCH",
    enrollPayload,
    accountData.token
  );

  const peer = updated?.config?.peers?.[0];
  const addrs = updated?.config?.interface?.addresses;
  if (!peer?.public_key || !addrs?.v4) {
    throw new Error("Cloudflare MASQUE enrollment response missing peer key or tunnel IPv4");
  }

  const epV4 = String(peer.endpoint?.v4 || "").replace(/:\d+$/, "");
  const epV6 = String(peer.endpoint?.v6 || "").replace(/^\[/, "").replace(/\]:\d+$/, "");

  return {
    private_key: bytesToBase64(sec1Bytes),
    endpoint_v4: epV4 || "162.159.198.1",
    endpoint_v6: epV6 || "2606:4700:d0::a29f:c601",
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
