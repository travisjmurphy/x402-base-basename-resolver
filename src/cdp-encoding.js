// Pure Web Crypto encoding, hashing, and canonical JSON helpers.
// Zero Node built-ins, Buffer, or process references.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8Encode(str) {
  return textEncoder.encode(String(str));
}

export function utf8Decode(bytes) {
  return textDecoder.decode(bytes);
}

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const clean = String(b64).replace(/\s+/g, "");
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64u) {
  let s = String(b64u).trim().replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  return base64ToBytes(s);
}

export function encodeJsonBase64(obj) {
  return bytesToBase64(utf8Encode(JSON.stringify(obj)));
}

export function decodeJsonBase64(str) {
  try {
    return JSON.parse(utf8Decode(base64ToBytes(str)));
  } catch {
    return null;
  }
}

export function decodeJsonBase64Url(str) {
  try {
    return JSON.parse(utf8Decode(base64UrlToBytes(str)));
  } catch {
    return null;
  }
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let hex = "";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sha256Bytes(input) {
  const data = typeof input === "string" ? utf8Encode(input) : new Uint8Array(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input));
}

export async function sha256Base64Url(input) {
  return bytesToBase64Url(await sha256Bytes(input));
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    pairs.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
  }
  return "{" + pairs.join(",") + "}";
}

// ASN.1 DER prefixes for Ed25519 PKCS#8 (16 bytes + 32-byte seed) and SPKI (12 bytes + 32-byte raw pubkey)
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

export function wrapEd25519SeedToPkcs8(seed) {
  const out = new Uint8Array(ED25519_PKCS8_PREFIX.length + seed.length);
  out.set(ED25519_PKCS8_PREFIX, 0);
  out.set(seed, ED25519_PKCS8_PREFIX.length);
  return out;
}

export function unwrapEd25519Pkcs8ToSeed(pkcs8) {
  return pkcs8.subarray(pkcs8.length - 32);
}

export function wrapEd25519PublicKeyToSpki(rawPub) {
  const out = new Uint8Array(ED25519_SPKI_PREFIX.length + rawPub.length);
  out.set(ED25519_SPKI_PREFIX, 0);
  out.set(rawPub, ED25519_SPKI_PREFIX.length);
  return out;
}

export function unwrapEd25519SpkiToRaw(spki) {
  return spki.subarray(spki.length - 32);
}

export function pemToBytes(pem) {
  const body = String(pem)
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return base64ToBytes(body);
}

export function bytesToPem(bytes, label) {
  const b64 = bytesToBase64(bytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

/**
 * Format an exact BigInt atomic USDC amount (6 decimals) as a decimal string.
 */
export function formatUsdcAtomic(amountAtomic) {
  const n = typeof amountAtomic === "bigint" ? amountAtomic : BigInt(String(amountAtomic));
  const negative = n < 0n;
  const abs = negative ? -n : n;
  const whole = abs / 1_000_000n;
  const frac = (abs % 1_000_000n).toString().padStart(6, "0");
  return (negative ? "-" : "") + whole.toString() + "." + frac;
}

export function encodeJsonBase64Url(value) {
  return bytesToBase64Url(utf8Encode(JSON.stringify(value)));
}

export function randomHex(byteLength = 16) {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

export function isEd25519Pkcs8(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 16) return false;
  // Check for OID 1.3.101.112 (06 03 2b 65 70) in AlgorithmIdentifier
  for (let i = 0; i <= Math.min(bytes.byteLength - 5, 20); i++) {
    if (
      bytes[i] === 0x06 &&
      bytes[i + 1] === 0x03 &&
      bytes[i + 2] === 0x2b &&
      bytes[i + 3] === 0x65 &&
      bytes[i + 4] === 0x70
    ) {
      return true;
    }
  }
  return false;
}


// Minimal ASN.1 DER reader/writer for SEC1 P-256 -> PKCS#8 conversion.
function readDerLength(bytes, offset) {
  if (offset >= bytes.length) throw new TypeError("Truncated DER length");
  const first = bytes[offset];
  if ((first & 0x80) === 0) {
    return { length: first, nextOffset: offset + 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 4 || offset + 1 + numBytes > bytes.length) {
    throw new TypeError("Invalid DER length encoding");
  }
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = (length << 8) | bytes[offset + 1 + i];
  }
  return { length, nextOffset: offset + 1 + numBytes };
}

function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) throw new TypeError("Truncated DER tag");
  const tag = bytes[offset];
  const { length, nextOffset } = readDerLength(bytes, offset + 1);
  const end = nextOffset + length;
  if (end > bytes.length) throw new TypeError("DER element exceeds buffer");
  return {
    tag,
    value: bytes.subarray(nextOffset, end),
    raw: bytes.subarray(offset, end),
    end,
  };
}

function encodeDerLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function encodeDerTlv(tag, value) {
  return concatBytes(new Uint8Array([tag]), encodeDerLength(value.byteLength), value);
}

// AlgorithmIdentifier for ECDSA P-256:
// SEQUENCE { OID 1.2.840.10045.2.1 (ecPublicKey), OID 1.2.840.10045.3.1.7 (prime256v1) }
const P256_ALGO_ID = new Uint8Array([
  0x30, 0x13,
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
]);

/**
 * Convert a SEC1 ECPrivateKey DER ("BEGIN EC PRIVATE KEY") for P-256
 * into a PKCS#8 PrivateKeyInfo DER accepted by Web Crypto importKey("pkcs8").
 */
export function convertSec1P256ToPkcs8(sec1Bytes) {
  const bytes = sec1Bytes instanceof Uint8Array ? sec1Bytes : new Uint8Array(sec1Bytes);
  const seq = readDerTlv(bytes, 0);
  if (seq.tag !== 0x30) throw new TypeError("SEC1 key must be a DER SEQUENCE");

  let pos = 0;
  const ver = readDerTlv(seq.value, pos);
  if (ver.tag !== 0x02 || ver.value.length !== 1 || ver.value[0] !== 1) {
    throw new TypeError("SEC1 key must have version INTEGER 1");
  }
  pos = ver.end;

  const privOctet = readDerTlv(seq.value, pos);
  if (privOctet.tag !== 0x04 || privOctet.value.length === 0 || privOctet.value.length > 32) {
    throw new TypeError("SEC1 P-256 privateKey must be an OCTET STRING of up to 32 bytes");
  }
  pos = privOctet.end;

  // Pad private key to 32 bytes if leading zero was stripped
  let privKey32 = privOctet.value;
  if (privKey32.length < 32) {
    const padded = new Uint8Array(32);
    padded.set(privKey32, 32 - privKey32.length);
    privKey32 = padded;
  }

  let pubKeyTagged = null;
  while (pos < seq.value.length) {
    const elem = readDerTlv(seq.value, pos);
    if (elem.tag === 0xa1) {
      pubKeyTagged = elem.raw;
    }
    pos = elem.end;
  }

  const innerParts = [
    ver.raw,
    encodeDerTlv(0x04, privKey32),
  ];
  if (pubKeyTagged) innerParts.push(pubKeyTagged);
  const innerEcPrivateKey = encodeDerTlv(0x30, concatBytes(...innerParts));

  const pkcs8Version = new Uint8Array([0x02, 0x01, 0x00]);
  const pkcs8PrivateKey = encodeDerTlv(0x04, innerEcPrivateKey);
  return encodeDerTlv(0x30, concatBytes(pkcs8Version, P256_ALGO_ID, pkcs8PrivateKey));
}
