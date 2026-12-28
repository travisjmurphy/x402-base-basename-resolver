// Unit tests (injected fetch mocks) plus live read-only Base Mainnet RPC tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BASENAMES_REGISTRY,
  BASENAMES_REVERSE_REGISTRAR,
  BASE_USDC,
  CHAIN_ID,
  DEFAULT_BASE_RPC_FALLBACK_URL,
  DEFAULT_BASE_RPC_URL,
  InputError,
  NETWORK,
  SEL_ADDR,
  SEL_DEFAULT_RESOLVER,
  SEL_NAME,
  SEL_NODE,
  SEL_RESOLVER,
  ZERO_ADDRESS,
  decodeAbiString,
  decodeAddressWord,
  encodeAddressCall,
  encodeBytes32Call,
  handleRequest,
  keccak256Hex,
  namehash,
  normalizeAddress,
  normalizeBaseName,
  resolveBaseName,
  reverseResolveBaseAddress,
  toChecksumAddress,
  type FetchLike,
} from "../src/index.ts";

const PAY_TO = "0x" + "1".repeat(40);
const PAYER = "0x" + "2".repeat(40);
const ENV = { X402_PAY_TO: PAY_TO, X402_FACILITATOR_URL: "https://facilitator.mock.test/x402" };

const MOCK_RESOLVER = "0xC6d566A56A1aFf6508b41f6c90ff131615583BCD";
const ALICE_ADDR = "0x2211d1D0020DAEA8039E46Cf1367962070d77DA9";
const CONTRACT_ADDR = "0x4200000000000000000000000000000000000006";
const ATTACKER_ADDR = "0x3333333333333333333333333333333333333333";

function padWord(hexNo0x: string): string {
  return "0x" + hexNo0x.toLowerCase().padStart(64, "0");
}

function encodeAbiString(str: string): string {
  const bytes = new TextEncoder().encode(str);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const paddedHex = hex.padEnd(Math.ceil(hex.length / 64) * 64 || 64, "0");
  const offset = (32).toString(16).padStart(64, "0");
  const len = bytes.length.toString(16).padStart(64, "0");
  return "0x" + offset + len + paddedHex;
}

function makePaymentHeader(): string {
  const payload = {
    x402Version: 2,
    scheme: "exact",
    network: NETWORK,
    payload: { authorization: { from: PAYER, to: PAY_TO, value: "2000" }, signature: "0x" + "ab".repeat(65) },
  };
  return btoa(JSON.stringify(payload));
}

function makeFacilitatorMock(): { fetchImpl: FetchLike; calls: string[] } {
  const calls: string[] = [];
  const fetchImpl: FetchLike = async (url) => {
    calls.push(url);
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: PAYER }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (url.endsWith("/settle")) {
      return new Response(
        JSON.stringify({ success: true, transaction: "0x" + "aa".repeat(32), network: NETWORK, payer: PAYER }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
  };
  return { fetchImpl, calls };
}

function makeRpcMock(handlers: {
  resolvers?: Record<string, string>;
  addrs?: Record<string, string>;
  codes?: Record<string, string>;
  reverseNodes?: Record<string, string>;
  reverseNames?: Record<string, string>;
  defaultResolver?: string;
  primaryStatus?: number;
}): { fetchImpl: FetchLike; urls: string[] } {
  const urls: string[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    urls.push(url);
    if (handlers.primaryStatus && url === DEFAULT_BASE_RPC_URL) {
      return new Response("Service Unavailable", { status: handlers.primaryStatus });
    }
    const req = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
    let result = "0x";
    if (req.method === "eth_call") {
      const callObj = req.params[0] as { to: string; data: string };
      const to = callObj.to.toLowerCase();
      const data = callObj.data.toLowerCase();
      const sel = data.slice(0, 10);
      const arg = "0x" + data.slice(10);

      if (to === BASENAMES_REGISTRY.toLowerCase() && sel === SEL_RESOLVER) {
        const r = handlers.resolvers?.[arg];
        result = r ? padWord(r.slice(2)) : padWord("0");
      } else if (sel === SEL_ADDR) {
        const a = handlers.addrs?.[arg];
        result = a ? padWord(a.slice(2)) : padWord("0");
      } else if (to === BASENAMES_REVERSE_REGISTRAR.toLowerCase() && sel === SEL_NODE) {
        const addrArg = "0x" + data.slice(34, 74);
        result = handlers.reverseNodes?.[addrArg] ?? "0x" + "11".repeat(32);
      } else if (to === BASENAMES_REVERSE_REGISTRAR.toLowerCase() && sel === SEL_DEFAULT_RESOLVER) {
        result = handlers.defaultResolver ? padWord(handlers.defaultResolver.slice(2)) : padWord("0");
      } else if (sel === SEL_NAME) {
        const n = handlers.reverseNames?.[arg] ?? "";
        result = encodeAbiString(n);
      }
    } else if (req.method === "eth_getCode") {
      const addr = String(req.params[0]).toLowerCase();
      result = handlers.codes?.[addr] ?? "0x";
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { fetchImpl, urls };
}

// 1. Keccak-256 & EIP-137 namehash test vectors
test("keccak256 and EIP-137 namehash match canonical vectors", () => {
  assert.equal(keccak256Hex(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256Hex("abc"), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(namehash(""), "0x0000000000000000000000000000000000000000000000000000000000000000");
  assert.equal(namehash("eth"), "0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae");
  assert.equal(namehash("base.eth"), "0xff1e3c0eb00ec714e34b6114125fbde1dea2f24a72fbf672e7b7fd5690328e10");
  assert.equal(namehash("jesse.base.eth"), "0x286c3ecf9d29c1d2cc5b4606d9f2164c4a6f069f8edcc0bb406b838b69856509");
  assert.equal(toChecksumAddress("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"), BASE_USDC);
});

// 2. Fail-closed Basename normalization
test("normalizeBaseName normalizes valid *.base.eth and rejects invalid inputs fail-closed", () => {
  assert.equal(normalizeBaseName("  JeSsE.BaSe.EtH "), "jesse.base.eth");
  assert.equal(normalizeBaseName("sub-1.alice-2.base.eth"), "sub-1.alice-2.base.eth");

  const badInputs: unknown[] = [
    "",
    "   ",
    null,
    123,
    "base.eth",
    "vitalik.eth",
    "foo.bar.com",
    ".jesse.base.eth",
    "jesse.base.eth.",
    "jesse..base.eth",
    "-jesse.base.eth",
    "jesse-.base.eth",
    "jesse\n.base.eth",
    "jesse\x00.base.eth",
    "jesse name.base.eth",
    "j\u0435sse.base.eth", // Cyrillic homoglyph e
    "a".repeat(64) + ".base.eth", // label > 63
    ("a".repeat(50) + ".").repeat(6) + "base.eth", // total > 253
  ];
  for (const bad of badInputs) {
    assert.throws(() => normalizeBaseName(bad), InputError, "Expected rejection for: " + JSON.stringify(bad));
  }
});

// 3. Fail-closed address normalization
test("normalizeAddress validates and checksums valid addresses and rejects bad/zero", () => {
  assert.equal(normalizeAddress("  0x833589fcd6edb6e08f4c7c32d4f71b54bda02913 "), BASE_USDC);
  for (const bad of ["", null, "0x1234", "not-an-address", ZERO_ADDRESS, "0x" + "g".repeat(40), ALICE_ADDR + "\n"]) {
    assert.throws(() => normalizeAddress(bad), InputError);
  }
});

// 4. ABI encoding/decoding helpers
test("ABI encoding and decoding helpers handle valid and empty values", () => {
  const node = namehash("jesse.base.eth");
  assert.equal(encodeBytes32Call(SEL_RESOLVER, node), SEL_RESOLVER + node.slice(2));
  assert.equal(encodeAddressCall(SEL_NODE, ALICE_ADDR), SEL_NODE + ALICE_ADDR.slice(2).toLowerCase().padStart(64, "0"));
  assert.equal(decodeAddressWord(padWord(ALICE_ADDR.slice(2))), ALICE_ADDR);
  assert.equal(decodeAddressWord(padWord("0")), null);
  assert.equal(decodeAbiString(encodeAbiString("jesse.base.eth")), "jesse.base.eth");
  assert.equal(decodeAbiString(encodeAbiString("")), "");
  assert.equal(decodeAbiString("0x"), "");
});

// 5. Free endpoints: health, discovery, openapi, llms.txt, mcp manifest
test("free endpoints return HTTP 200 and accurate metadata", async () => {
  const healthRes = await handleRequest(new Request("https://worker.test/health"), ENV);
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as Record<string, unknown>;
  assert.equal(health.ok, true);
  assert.equal(health.chainId, CHAIN_ID);
  assert.equal(health.registry, BASENAMES_REGISTRY);
  assert.equal(health.reverseRegistrar, BASENAMES_REVERSE_REGISTRAR);

  const discRes = await handleRequest(new Request("https://worker.test/.well-known/x402.json"), ENV);
  assert.equal(discRes.status, 200);
  const disc = (await discRes.json()) as Record<string, unknown>;
  assert.equal(disc.x402Version, 2);
  assert.equal(disc.configured, true);
  assert.equal(disc.payTo, PAY_TO);
  assert.equal((disc.resources as unknown[]).length, 5);

  const oaRes = await handleRequest(new Request("https://worker.test/openapi.json"), ENV);
  assert.equal(oaRes.status, 200);
  const oa = (await oaRes.json()) as { openapi: string; paths: Record<string, unknown> };
  assert.equal(oa.openapi, "3.1.0");
  assert.ok(oa.paths["/v1/resolve-basename"]);
  assert.ok(oa.paths["/v1/reverse-basename"]);

  const llmsRes = await handleRequest(new Request("https://worker.test/llms.txt"), ENV);
  assert.equal(llmsRes.status, 200);
  assert.match(await llmsRes.text(), /x402-base-basename-resolver/);
});

// 6. X402_PAY_TO secret-only fail-closed 503 check
test("unset X402_PAY_TO returns 503 PAY_TO_UNSET on all paid routes and MCP tools/call", async () => {
  const discRes = await handleRequest(new Request("https://worker.test/.well-known/x402.json"), {});
  assert.equal(discRes.status, 200);
  const disc = (await discRes.json()) as Record<string, unknown>;
  assert.equal(disc.configured, false);
  assert.equal(disc.payTo, null);

  for (const req of [
    new Request("https://worker.test/v1/resolve-basename?name=jesse.base.eth"),
    new Request("https://worker.test/v1/resolve-basename", { method: "POST", body: JSON.stringify({ name: "jesse.base.eth" }) }),
    new Request("https://worker.test/v1/reverse-basename?address=" + ALICE_ADDR),
    new Request("https://worker.test/v1/reverse-basename", { method: "POST", body: JSON.stringify({ address: ALICE_ADDR }) }),
    new Request("https://worker.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "resolve_base_name", arguments: { name: "jesse.base.eth" } } }),
    }),
  ]) {
    const res = await handleRequest(req, {});
    assert.equal(res.status, 503);
    const body = (await res.json()) as { error: string; code: string };
    assert.equal(body.code, "PAY_TO_UNSET");
  }
});

// 7. Unpaid requests return HTTP 402 with PAYMENT-REQUIRED header
test("unpaid requests return HTTP 402 with x402 v2 PAYMENT-REQUIRED header ($0.002 / 2000 atomic)", async () => {
  const res = await handleRequest(new Request("https://worker.test/v1/resolve-basename?name=jesse.base.eth"), ENV);
  assert.equal(res.status, 402);
  const hdr = res.headers.get("PAYMENT-REQUIRED");
  assert.ok(hdr);
  const decoded = JSON.parse(atob(hdr)) as { x402Version: number; accepts: { amount: string; network: string; asset: string; payTo: string }[] };
  assert.equal(decoded.x402Version, 2);
  assert.equal(decoded.accepts[0].amount, "2000");
  assert.equal(decoded.accepts[0].network, NETWORK);
  assert.equal(decoded.accepts[0].asset, BASE_USDC);
  assert.equal(decoded.accepts[0].payTo, PAY_TO);
});

// 8. Paid forward resolution (EOA and contract) + unresolved
test("paid /v1/resolve-basename classifies EOA, contract, and unresolved names", async () => {
  const aliceNode = namehash("alice.base.eth");
  const vaultNode = namehash("vault.base.eth");
  const rpc = makeRpcMock({
    resolvers: { [aliceNode]: MOCK_RESOLVER, [vaultNode]: MOCK_RESOLVER },
    addrs: { [aliceNode]: ALICE_ADDR, [vaultNode]: CONTRACT_ADDR },
    codes: { [ALICE_ADDR.toLowerCase()]: "0x", [CONTRACT_ADDR.toLowerCase()]: "0x6080604052" },
  });
  const fac = makeFacilitatorMock();

  // EOA via GET
  const res1 = await handleRequest(
    new Request("https://worker.test/v1/resolve-basename?name=Alice.Base.Eth", { headers: { "PAYMENT-SIGNATURE": makePaymentHeader() } }),
    ENV,
    { fetchImpl: rpc.fetchImpl, facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(res1.status, 200);
  assert.ok(res1.headers.get("PAYMENT-RESPONSE"));
  const b1 = (await res1.json()) as Record<string, unknown>;
  assert.equal(b1.resolved, true);
  assert.equal(b1.name, "alice.base.eth");
  assert.equal(b1.address, ALICE_ADDR);
  assert.equal(b1.addressType, "eoa");
  assert.equal(b1.chainId, 8453);

  // Contract via POST
  const res2 = await handleRequest(
    new Request("https://worker.test/v1/resolve-basename", {
      method: "POST",
      headers: { "content-type": "application/json", "PAYMENT-SIGNATURE": makePaymentHeader() },
      body: JSON.stringify({ name: "vault.base.eth" }),
    }),
    ENV,
    { fetchImpl: rpc.fetchImpl, facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(res2.status, 200);
  const b2 = (await res2.json()) as Record<string, unknown>;
  assert.equal(b2.resolved, true);
  assert.equal(b2.address, CONTRACT_ADDR);
  assert.equal(b2.addressType, "contract");

  // Unresolved
  const res3 = await handleRequest(
    new Request("https://worker.test/v1/resolve-basename?name=unregistered-xyz.base.eth", { headers: { "PAYMENT-SIGNATURE": makePaymentHeader() } }),
    ENV,
    { fetchImpl: rpc.fetchImpl, facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(res3.status, 200);
  const b3 = (await res3.json()) as Record<string, unknown>;
  assert.equal(b3.resolved, false);
  assert.equal(b3.address, null);
  assert.equal(b3.addressType, null);
});

// 9. Paid reverse resolution + spoofed reverse detection
test("reverse resolution verifies matching forward record and catches spoofed reverse record", async () => {
  const aliceNode = namehash("alice.base.eth");
  const aliceRevNode = "0x" + "aa".repeat(32);
  const attackerRevNode = "0x" + "bb".repeat(32);
  const rpc = makeRpcMock({
    resolvers: {
      [aliceNode]: MOCK_RESOLVER,
      [aliceRevNode]: MOCK_RESOLVER,
      [attackerRevNode]: MOCK_RESOLVER,
    },
    addrs: { [aliceNode]: ALICE_ADDR },
    codes: { [ALICE_ADDR.toLowerCase()]: "0x" },
    reverseNodes: {
      [ALICE_ADDR.toLowerCase()]: aliceRevNode,
      [ATTACKER_ADDR.toLowerCase()]: attackerRevNode,
    },
    reverseNames: {
      [aliceRevNode]: "alice.base.eth",
      [attackerRevNode]: "alice.base.eth", // Spoofed! Attacker claims alice.base.eth
    },
  });
  const fac = makeFacilitatorMock();

  // Legitimate reverse lookup
  const okRes = await handleRequest(
    new Request("https://worker.test/v1/reverse-basename?address=" + ALICE_ADDR, { headers: { "PAYMENT-SIGNATURE": makePaymentHeader() } }),
    ENV,
    { fetchImpl: rpc.fetchImpl, facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(okRes.status, 200);
  const okBody = (await okRes.json()) as Record<string, unknown>;
  assert.equal(okBody.resolved, true);
  assert.equal(okBody.name, "alice.base.eth");
  assert.equal(okBody.forwardAddress, ALICE_ADDR);
  assert.equal(okBody.forwardVerified, true);
  assert.equal(okBody.spoofWarning, null);

  // Spoofed reverse lookup -> forwardVerified: false!
  const spoofRes = await handleRequest(
    new Request("https://worker.test/v1/reverse-basename", {
      method: "POST",
      headers: { "content-type": "application/json", "PAYMENT-SIGNATURE": makePaymentHeader() },
      body: JSON.stringify({ address: ATTACKER_ADDR }),
    }),
    ENV,
    { fetchImpl: rpc.fetchImpl, facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(spoofRes.status, 200);
  const spoofBody = (await spoofRes.json()) as Record<string, unknown>;
  assert.equal(spoofBody.resolved, true);
  assert.equal(spoofBody.name, "alice.base.eth");
  assert.equal(spoofBody.forwardAddress, ALICE_ADDR);
  assert.equal(spoofBody.forwardVerified, false);
  assert.match(String(spoofBody.spoofWarning), /Forward resolution mismatch/);
});

// 10. Primary RPC HTTP 503 automatic fallback to mainnet.base.org
test("primary RPC HTTP 503 automatically falls back to mainnet.base.org", async () => {
  const aliceNode = namehash("alice.base.eth");
  const rpc = makeRpcMock({
    primaryStatus: 503,
    resolvers: { [aliceNode]: MOCK_RESOLVER },
    addrs: { [aliceNode]: ALICE_ADDR },
    codes: { [ALICE_ADDR.toLowerCase()]: "0x" },
  });

  const out = await resolveBaseName("alice.base.eth", { fetchImpl: rpc.fetchImpl });
  assert.equal(out.resolved, true);
  assert.equal(out.address, ALICE_ADDR);
  assert.equal(out.fallbackUsed, true);
  assert.equal(out.rpcUrlUsed, DEFAULT_BASE_RPC_FALLBACK_URL);
  assert.ok(rpc.urls.includes(DEFAULT_BASE_RPC_URL));
  assert.ok(rpc.urls.includes(DEFAULT_BASE_RPC_FALLBACK_URL));
});

// 11. Invalid input returns 400 and skips facilitator settlement
test("invalid input returns HTTP 400 and skips settlement", async () => {
  const fac = makeFacilitatorMock();
  const res = await handleRequest(
    new Request("https://worker.test/v1/resolve-basename?name=bad..name.eth", { headers: { "PAYMENT-SIGNATURE": makePaymentHeader() } }),
    ENV,
    { facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(res.status, 400);
  assert.equal(fac.calls.filter((u) => u.endsWith("/settle")).length, 0);
});

// 12. MCP JSON-RPC 2.0 (free initialize/tools/list + paid tools/call)
test("MCP JSON-RPC 2.0 serves free initialize/tools/list and paid tools/call", async () => {
  const initRes = await handleRequest(
    new Request("https://worker.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    }),
    ENV
  );
  assert.equal(initRes.status, 200);

  const listRes = await handleRequest(
    new Request("https://worker.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    }),
    ENV
  );
  assert.equal(listRes.status, 200);
  const listBody = (await listRes.json()) as { result: { tools: { name: string }[] } };
  assert.deepEqual(
    listBody.result.tools.map((t) => t.name),
    ["resolve_base_name", "reverse_resolve_base_address"]
  );

  // Unpaid tools/call -> 402
  const unpaidRes = await handleRequest(
    new Request("https://worker.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "resolve_base_name", arguments: { name: "alice.base.eth" } } }),
    }),
    ENV
  );
  assert.equal(unpaidRes.status, 402);

  // Paid tools/call -> 200
  const aliceNode = namehash("alice.base.eth");
  const rpc = makeRpcMock({
    resolvers: { [aliceNode]: MOCK_RESOLVER },
    addrs: { [aliceNode]: ALICE_ADDR },
    codes: { [ALICE_ADDR.toLowerCase()]: "0x" },
  });
  const fac = makeFacilitatorMock();
  const paidRes = await handleRequest(
    new Request("https://worker.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", "PAYMENT-SIGNATURE": makePaymentHeader() },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "resolve_base_name", arguments: { name: "alice.base.eth" } } }),
    }),
    ENV,
    { fetchImpl: rpc.fetchImpl, facilitatorFetchImpl: fac.fetchImpl }
  );
  assert.equal(paidRes.status, 200);
  const paidBody = (await paidRes.json()) as { result: { structuredContent: { address: string } } };
  assert.equal(paidBody.result.structuredContent.address, ALICE_ADDR);
});

// 13. Live read-only Base Mainnet RPC test: forward resolution of jesse.base.eth & base.base.eth
test("LIVE Base Mainnet RPC: forward resolves jesse.base.eth and base.base.eth", async () => {
  const jesse = await resolveBaseName("jesse.base.eth");
  assert.equal(jesse.resolved, true);
  assert.equal(jesse.name, "jesse.base.eth");
  assert.equal(jesse.chainId, 8453);
  assert.ok(jesse.resolver && /^0x[0-9a-fA-F]{40}$/.test(jesse.resolver));
  assert.ok(jesse.address && /^0x[0-9a-fA-F]{40}$/.test(jesse.address));
  assert.ok(jesse.addressType === "eoa" || jesse.addressType === "contract");

  const base = await resolveBaseName("base.base.eth");
  assert.equal(base.resolved, true);
  assert.equal(base.name, "base.base.eth");
  assert.ok(base.address && /^0x[0-9a-fA-F]{40}$/.test(base.address));
});

// 14. Live read-only Base Mainnet RPC test: reverse resolution + forwardVerified for jesse.base.eth address
test("LIVE Base Mainnet RPC: reverse resolves jesse.base.eth address with forwardVerified=true", async () => {
  const fwd = await resolveBaseName("jesse.base.eth");
  assert.equal(fwd.resolved, true);
  assert.ok(fwd.address);

  const rev = await reverseResolveBaseAddress(fwd.address);
  assert.equal(rev.resolved, true);
  assert.equal(rev.name, "jesse.base.eth");
  assert.equal(rev.forwardVerified, true);
  assert.equal(rev.spoofWarning, null);
  assert.equal(rev.forwardAddress?.toLowerCase(), fwd.address.toLowerCase());
});
