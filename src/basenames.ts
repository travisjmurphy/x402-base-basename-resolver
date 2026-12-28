// Live Base Mainnet Basenames (*.base.eth) forward and reverse resolution
// over public read-only JSON-RPC. Pure Web Standards, zero runtime dependencies.

import { hexToBytes, namehash, toChecksumAddress } from "./keccak.ts";

export const NETWORK = "eip155:8453";
export const CHAIN_ID = 8453;
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

// Official Base Mainnet Basenames contracts
export const BASENAMES_REGISTRY = "0xb94704422c2a1e396835a571837aa5ae53285a95";
export const BASENAMES_REVERSE_REGISTRAR = "0x79EA96012eea67A83431F1701B3dFf7e37F9E282";

export const DEFAULT_BASE_RPC_URL = "https://base-rpc.publicnode.com";
export const DEFAULT_BASE_RPC_FALLBACK_URL = "https://mainnet.base.org";
export const DEFAULT_RPC_TIMEOUT_MS = 8_000;

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
export const ZERO_BYTES32 = "0x" + "00".repeat(32);

// ABI 4-byte function selectors
export const SEL_RESOLVER = "0x0178b8bf";         // resolver(bytes32)
export const SEL_ADDR = "0x3b3b57de";             // addr(bytes32)
export const SEL_NODE = "0xbffbe61c";             // node(address)
export const SEL_DEFAULT_RESOLVER = "0x828eab0e"; // defaultResolver()
export const SEL_NAME = "0x691f3431";             // name(bytes32)

export const MAX_NAME_LENGTH = 253;
export const MAX_LABEL_LENGTH = 63;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export class InputError extends Error {
  readonly code: string;
  readonly field: string;
  constructor(code: string, field: string, message: string) {
    super(message);
    this.name = "InputError";
    this.code = code;
    this.field = field;
  }
}

export class RpcError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "RpcError";
    this.code = code;
  }
}

export interface RpcOptions {
  rpcUrl?: string;
  fallbackUrl?: string;
  timeoutMs?: number;
  fetchImpl?: FetchLike;
}

export interface RpcCallResult {
  result: string;
  rpcUrlUsed: string;
  fallbackUsed: boolean;
}

/**
 * Normalize and fail-closed validate a Base Mainnet Basename (*.base.eth).
 * Rejects control chars, non-ASCII / homoglyphs, whitespace, empty labels,
 * leading/trailing hyphens, oversized names (>253) or labels (>63), and non-*.base.eth names.
 */
export function normalizeBaseName(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new InputError("INVALID_NAME", "name", "Basename must be a non-empty string (e.g. jesse.base.eth).");
  }
  if (raw.length === 0) {
    throw new InputError("INVALID_NAME", "name", "Basename must not be empty.");
  }
  if (raw.length > MAX_NAME_LENGTH + 16) {
    throw new InputError("NAME_TOO_LONG", "name", "Basename exceeds maximum length of " + MAX_NAME_LENGTH + " characters.");
  }
  // Reject control characters and non-ASCII characters (prevents homoglyph / control injection)
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new InputError("INVALID_NAME_CHARS", "name", "Basename contains disallowed control characters.");
  }
  if (/[^\x20-\x7e]/.test(raw)) {
    throw new InputError("INVALID_NAME_CHARS", "name", "Basename must contain printable ASCII characters only.");
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new InputError("INVALID_NAME", "name", "Basename must not be empty.");
  }
  if (trimmed.length > MAX_NAME_LENGTH) {
    throw new InputError("NAME_TOO_LONG", "name", "Basename exceeds maximum length of " + MAX_NAME_LENGTH + " characters.");
  }
  if (/\s/.test(trimmed)) {
    throw new InputError("INVALID_NAME_CHARS", "name", "Basename must not contain whitespace.");
  }
  if (trimmed.startsWith(".") || trimmed.endsWith(".")) {
    throw new InputError("INVALID_NAME_FORMAT", "name", "Basename must not have leading or trailing dots.");
  }
  const labels = trimmed.split(".");
  if (labels.length < 3 || labels[labels.length - 2] !== "base" || labels[labels.length - 1] !== "eth") {
    throw new InputError("INVALID_BASENAME_SUFFIX", "name", "Basename must be a valid *.base.eth name (e.g. jesse.base.eth).");
  }
  for (const label of labels) {
    if (label.length === 0) {
      throw new InputError("INVALID_LABEL", "name", "Basename contains an empty label.");
    }
    if (label.length > MAX_LABEL_LENGTH) {
      throw new InputError("LABEL_TOO_LONG", "name", "Each label must be at most " + MAX_LABEL_LENGTH + " characters.");
    }
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      throw new InputError(
        "INVALID_LABEL",
        "name",
        "Each label must use ASCII lowercase letters, digits, or internal hyphens (no leading/trailing hyphens)."
      );
    }
  }
  return trimmed;
}

/**
 * Normalize and fail-closed validate a Base EVM address (0x + 40 hex chars, non-zero).
 * Returns EIP-55 checksummed address.
 */
export function normalizeAddress(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new InputError("INVALID_ADDRESS", "address", "Address must be a 0x-prefixed 40-hex-character string.");
  }
  if (raw.length > 64 || /[\x00-\x1f\x7f]/.test(raw)) {
    throw new InputError("INVALID_ADDRESS", "address", "Address contains invalid characters or exceeds maximum length.");
  }
  const trimmed = raw.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new InputError("INVALID_ADDRESS", "address", "Address must match ^0x[0-9a-fA-F]{40}$.");
  }
  if (trimmed.toLowerCase() === ZERO_ADDRESS) {
    throw new InputError("ZERO_ADDRESS", "address", "Zero address is not allowed for reverse lookup.");
  }
  return toChecksumAddress(trimmed);
}

export function encodeBytes32Call(selector: string, bytes32Hex: string): string {
  const clean = bytes32Hex.startsWith("0x") ? bytes32Hex.slice(2) : bytes32Hex;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("Invalid bytes32 hex: " + bytes32Hex);
  }
  return selector + clean.toLowerCase();
}

export function encodeAddressCall(selector: string, addressHex: string): string {
  const clean = addressHex.startsWith("0x") ? addressHex.slice(2) : addressHex;
  if (!/^[0-9a-fA-F]{40}$/.test(clean)) {
    throw new Error("Invalid address hex: " + addressHex);
  }
  return selector + clean.toLowerCase().padStart(64, "0");
}

export function decodeAddressWord(hex: string): string | null {
  if (!hex || typeof hex !== "string" || !hex.startsWith("0x")) return null;
  const clean = hex.slice(2);
  if (clean.length < 64 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const addr = "0x" + clean.slice(24, 64).toLowerCase();
  if (addr === ZERO_ADDRESS) return null;
  return toChecksumAddress(addr);
}

export function decodeBytes32Word(hex: string): string | null {
  if (!hex || typeof hex !== "string" || !hex.startsWith("0x")) return null;
  const clean = hex.slice(2);
  if (clean.length < 64 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  return "0x" + clean.slice(0, 64).toLowerCase();
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export function decodeAbiString(hex: string): string {
  if (!hex || typeof hex !== "string" || hex === "0x" || !hex.startsWith("0x")) return "";
  const clean = hex.slice(2);
  if (clean.length < 128 || !/^[0-9a-fA-F]+$/.test(clean)) return "";
  const offsetBytes = parseInt(clean.slice(0, 64), 16);
  if (!Number.isSafeInteger(offsetBytes) || offsetBytes < 0) return "";
  const lenPos = offsetBytes * 2;
  if (lenPos + 64 > clean.length) return "";
  const strLen = parseInt(clean.slice(lenPos, lenPos + 64), 16);
  if (!Number.isSafeInteger(strLen) || strLen <= 0 || strLen > 4096) return "";
  const dataStart = lenPos + 64;
  const dataEnd = dataStart + strLen * 2;
  if (dataEnd > clean.length) return "";
  const bytes = hexToBytes(clean.slice(dataStart, dataEnd));
  return utf8Decoder.decode(bytes);
}

async function singleRpcCall(
  url: string,
  method: string,
  params: unknown[],
  fetchImpl: FetchLike,
  timeoutMs: number
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new RpcError("RPC_HTTP_ERROR", "RPC HTTP " + res.status + " from " + url);
    }
    let data: { result?: unknown; error?: { code?: number; message?: string } };
    try {
      data = (await res.json()) as typeof data;
    } catch {
      throw new RpcError("RPC_INVALID_JSON", "Invalid JSON response from " + url);
    }
    if (data.error) {
      throw new RpcError("RPC_CALL_ERROR", "RPC error from " + url + ": " + (data.error.message ?? String(data.error.code ?? "unknown")));
    }
    if (typeof data.result !== "string") {
      throw new RpcError("RPC_MISSING_RESULT", "Missing string result from " + url);
    }
    return data.result;
  } catch (err) {
    if (err instanceof RpcError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new RpcError("RPC_NETWORK_ERROR", "RPC request failed (" + url + "): " + msg);
  } finally {
    clearTimeout(timer);
  }
}

export async function rpcCall(method: string, params: unknown[], opts: RpcOptions = {}): Promise<RpcCallResult> {
  const primaryUrl = opts.rpcUrl || DEFAULT_BASE_RPC_URL;
  const fallbackUrl = opts.fallbackUrl !== undefined ? opts.fallbackUrl : DEFAULT_BASE_RPC_FALLBACK_URL;
  const fetchImpl = opts.fetchImpl ?? (globalThis.fetch as FetchLike);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;

  try {
    const result = await singleRpcCall(primaryUrl, method, params, fetchImpl, timeoutMs);
    return { result, rpcUrlUsed: primaryUrl, fallbackUsed: false };
  } catch (primaryErr) {
    if (!fallbackUrl || fallbackUrl === primaryUrl) {
      throw primaryErr instanceof RpcError ? primaryErr : new RpcError("RPC_ERROR", String(primaryErr));
    }
    try {
      const result = await singleRpcCall(fallbackUrl, method, params, fetchImpl, timeoutMs);
      return { result, rpcUrlUsed: fallbackUrl, fallbackUsed: true };
    } catch (fallbackErr) {
      const pMsg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
      const fMsg = fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr);
      throw new RpcError("RPC_BOTH_FAILED", "Primary and fallback Base Mainnet RPCs failed. Primary: " + pMsg + "; Fallback: " + fMsg);
    }
  }
}

async function ethCall(to: string, data: string, opts: RpcOptions): Promise<RpcCallResult> {
  return rpcCall("eth_call", [{ to, data }, "latest"], opts);
}

export type AddressType = "eoa" | "contract" | null;

export interface ForwardResolveResult {
  resolved: boolean;
  name: string;
  node: string;
  resolver: string | null;
  address: string | null;
  addressType: AddressType;
  chainId: number;
  network: string;
  registry: string;
  rpcUrlUsed: string;
  fallbackUsed: boolean;
}

export async function resolveBaseName(rawName: unknown, opts: RpcOptions = {}): Promise<ForwardResolveResult> {
  const name = normalizeBaseName(rawName);
  const node = namehash(name);

  let fallbackUsed = false;
  let rpcUrlUsed = opts.rpcUrl || DEFAULT_BASE_RPC_URL;

  const resolverCall = await ethCall(BASENAMES_REGISTRY, encodeBytes32Call(SEL_RESOLVER, node), opts);
  fallbackUsed = fallbackUsed || resolverCall.fallbackUsed;
  rpcUrlUsed = resolverCall.rpcUrlUsed;

  const resolver = decodeAddressWord(resolverCall.result);
  if (!resolver) {
    return {
      resolved: false,
      name,
      node,
      resolver: null,
      address: null,
      addressType: null,
      chainId: CHAIN_ID,
      network: NETWORK,
      registry: BASENAMES_REGISTRY,
      rpcUrlUsed,
      fallbackUsed,
    };
  }

  const addrCall = await ethCall(resolver, encodeBytes32Call(SEL_ADDR, node), opts);
  fallbackUsed = fallbackUsed || addrCall.fallbackUsed;
  rpcUrlUsed = addrCall.rpcUrlUsed;

  const address = decodeAddressWord(addrCall.result);
  if (!address) {
    return {
      resolved: false,
      name,
      node,
      resolver,
      address: null,
      addressType: null,
      chainId: CHAIN_ID,
      network: NETWORK,
      registry: BASENAMES_REGISTRY,
      rpcUrlUsed,
      fallbackUsed,
    };
  }

  const codeCall = await rpcCall("eth_getCode", [address, "latest"], opts);
  fallbackUsed = fallbackUsed || codeCall.fallbackUsed;
  rpcUrlUsed = codeCall.rpcUrlUsed;

  const code = codeCall.result;
  const addressType: AddressType = code && code !== "0x" && code !== "0x0" ? "contract" : "eoa";

  return {
    resolved: true,
    name,
    node,
    resolver,
    address,
    addressType,
    chainId: CHAIN_ID,
    network: NETWORK,
    registry: BASENAMES_REGISTRY,
    rpcUrlUsed,
    fallbackUsed,
  };
}

export interface ReverseResolveResult {
  resolved: boolean;
  address: string;
  reverseNode: string;
  resolver: string | null;
  name: string | null;
  normalizedName: string | null;
  forwardAddress: string | null;
  forwardVerified: boolean;
  spoofWarning: string | null;
  chainId: number;
  network: string;
  reverseRegistrar: string;
  registry: string;
  rpcUrlUsed: string;
  fallbackUsed: boolean;
}

export async function reverseResolveBaseAddress(rawAddress: unknown, opts: RpcOptions = {}): Promise<ReverseResolveResult> {
  const address = normalizeAddress(rawAddress);

  let fallbackUsed = false;
  let rpcUrlUsed = opts.rpcUrl || DEFAULT_BASE_RPC_URL;

  const nodeCall = await ethCall(BASENAMES_REVERSE_REGISTRAR, encodeAddressCall(SEL_NODE, address), opts);
  fallbackUsed = fallbackUsed || nodeCall.fallbackUsed;
  rpcUrlUsed = nodeCall.rpcUrlUsed;

  const reverseNode = decodeBytes32Word(nodeCall.result);
  if (!reverseNode || reverseNode === ZERO_BYTES32) {
    throw new RpcError("INVALID_REVERSE_NODE", "Reverse registrar returned invalid node for address.");
  }

  const regResolverCall = await ethCall(BASENAMES_REGISTRY, encodeBytes32Call(SEL_RESOLVER, reverseNode), opts);
  fallbackUsed = fallbackUsed || regResolverCall.fallbackUsed;
  rpcUrlUsed = regResolverCall.rpcUrlUsed;

  let resolver = decodeAddressWord(regResolverCall.result);
  if (!resolver) {
    const defResolverCall = await ethCall(BASENAMES_REVERSE_REGISTRAR, SEL_DEFAULT_RESOLVER, opts);
    fallbackUsed = fallbackUsed || defResolverCall.fallbackUsed;
    rpcUrlUsed = defResolverCall.rpcUrlUsed;
    resolver = decodeAddressWord(defResolverCall.result);
  }

  if (!resolver) {
    return {
      resolved: false,
      address,
      reverseNode,
      resolver: null,
      name: null,
      normalizedName: null,
      forwardAddress: null,
      forwardVerified: false,
      spoofWarning: null,
      chainId: CHAIN_ID,
      network: NETWORK,
      reverseRegistrar: BASENAMES_REVERSE_REGISTRAR,
      registry: BASENAMES_REGISTRY,
      rpcUrlUsed,
      fallbackUsed,
    };
  }

  const nameCall = await ethCall(resolver, encodeBytes32Call(SEL_NAME, reverseNode), opts);
  fallbackUsed = fallbackUsed || nameCall.fallbackUsed;
  rpcUrlUsed = nameCall.rpcUrlUsed;

  const rawRevName = decodeAbiString(nameCall.result);
  if (!rawRevName) {
    return {
      resolved: false,
      address,
      reverseNode,
      resolver,
      name: null,
      normalizedName: null,
      forwardAddress: null,
      forwardVerified: false,
      spoofWarning: null,
      chainId: CHAIN_ID,
      network: NETWORK,
      reverseRegistrar: BASENAMES_REVERSE_REGISTRAR,
      registry: BASENAMES_REGISTRY,
      rpcUrlUsed,
      fallbackUsed,
    };
  }

  // Forward-resolution verification to catch spoofed reverse records
  let normalizedName: string | null = null;
  let forwardAddress: string | null = null;
  let forwardVerified = false;
  let spoofWarning: string | null = null;

  try {
    normalizedName = normalizeBaseName(rawRevName);
  } catch {
    spoofWarning = "Reverse record is not a valid normalized *.base.eth name; forward verification failed.";
  }

  if (normalizedName) {
    const fwd = await resolveBaseName(normalizedName, opts);
    fallbackUsed = fallbackUsed || fwd.fallbackUsed;
    rpcUrlUsed = fwd.rpcUrlUsed;
    forwardAddress = fwd.address;
    if (forwardAddress && forwardAddress.toLowerCase() === address.toLowerCase()) {
      forwardVerified = true;
    } else {
      forwardVerified = false;
      spoofWarning = forwardAddress
        ? "Forward resolution mismatch: " + normalizedName + " resolves to " + forwardAddress + ", not " + address + "."
        : "Forward resolution returned no address for " + normalizedName + ".";
    }
  }

  return {
    resolved: true,
    address,
    reverseNode,
    resolver,
    name: rawRevName,
    normalizedName,
    forwardAddress,
    forwardVerified,
    spoofWarning,
    chainId: CHAIN_ID,
    network: NETWORK,
    reverseRegistrar: BASENAMES_REVERSE_REGISTRAR,
    registry: BASENAMES_REGISTRY,
    rpcUrlUsed,
    fallbackUsed,
  };
}
