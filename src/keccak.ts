// Pure TypeScript Keccak-256 (original Keccak padding 0x01, used by Ethereum/EIP-137)
// and EIP-137 ENS/Basenames namehash + EIP-55 checksum address.
// Zero runtime dependencies, zero Node builtins.

const MASK64 = 0xffffffffffffffffn;

const ROUND_CONSTANTS: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const ROTATION_OFFSETS: readonly (readonly number[])[] = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

function rotl64(x: bigint, n: number): bigint {
  if (n === 0) return x;
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function keccak256(input: Uint8Array): Uint8Array {
  const rate = 136; // 1088 bits for Keccak-256
  const state = new BigUint64Array(25);
  const padLen = rate - (input.length % rate);
  const padded = new Uint8Array(input.length + padLen);
  padded.set(input);
  padded[input.length] = 0x01; // Ethereum Keccak-256 domain byte (not SHA3-256's 0x06)
  padded[padded.length - 1] |= 0x80;

  const C = new BigUint64Array(5);
  const D = new BigUint64Array(5);
  const B = new BigUint64Array(25);

  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < 17; i++) {
      let lane = 0n;
      const base = offset + i * 8;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[base + b]) << BigInt(b * 8);
      }
      state[i] ^= lane;
    }

    for (let round = 0; round < 24; round++) {
      // Theta
      for (let x = 0; x < 5; x++) {
        C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
      }
      for (let x = 0; x < 5; x++) {
        D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
      }
      for (let x = 0; x < 5; x++) {
        for (let y = 0; y < 5; y++) {
          state[x + 5 * y] ^= D[x];
        }
      }

      // Rho and Pi
      for (let x = 0; x < 5; x++) {
        for (let y = 0; y < 5; y++) {
          B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], ROTATION_OFFSETS[x][y]);
        }
      }

      // Chi
      for (let x = 0; x < 5; x++) {
        for (let y = 0; y < 5; y++) {
          state[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y] & MASK64) & B[((x + 2) % 5) + 5 * y]);
        }
      }

      // Iota
      state[0] ^= ROUND_CONSTANTS[round];
    }
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const lane = state[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
}

const utf8Encoder = new TextEncoder();

export function keccak256Hex(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? utf8Encoder.encode(input) : input;
  return bytesToHex(keccak256(bytes));
}

/**
 * Compute EIP-137 namehash for a normalized domain name.
 * namehash("") === 0x00...00 (32 zero bytes).
 */
export function namehash(name: string): string {
  let node: Uint8Array = new Uint8Array(32);
  if (!name) return bytesToHex(node);
  const labels = name.split(".").reverse();
  for (const label of labels) {
    const labelHash = keccak256(utf8Encoder.encode(label));
    const combined = new Uint8Array(64);
    combined.set(node, 0);
    combined.set(labelHash, 32);
    node = keccak256(combined);
  }
  return bytesToHex(node);
}

/**
 * EIP-55 mixed-case checksum address encoding.
 */
export function toChecksumAddress(address: string): string {
  const lower = address.slice(2).toLowerCase();
  const hashHex = keccak256Hex(lower).slice(2);
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const ch = lower[i];
    if (ch >= "a" && ch <= "f" && parseInt(hashHex[i], 16) >= 8) {
      out += ch.toUpperCase();
    } else {
      out += ch;
    }
  }
  return out;
}
